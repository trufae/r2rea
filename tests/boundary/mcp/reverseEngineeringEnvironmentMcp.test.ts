import { chmod, writeFile } from "node:fs/promises";
import { join } from "node:path";

import type { Client } from "@modelcontextprotocol/client";
import type { CallToolResult } from "@modelcontextprotocol/server";
import { expect, it } from "vitest";

import { advertiseToolInput } from "../../../src/contracts/advertisedTool.js";
import { COMPACT_INPUT_SCHEMA_PRESENTATION } from "../../../src/contracts/mcpSchemaPresentation.js";
import { REVERSE_ENGINEERING_TOOL_CONTRACTS } from "../../../src/contracts/reverseEngineeringToolContracts.js";
import { advertisedInputJsonSchema } from "../../../src/contracts/toolSchemaMetadata.js";
import { radare2CommandLimitations } from "../../../src/radare2/Radare2Command.js";
import { parseMcpToolError } from "../../fixtures/mcpToolError.js";
import { createProviderEnvironmentMcpHarness } from "../../support/reverseDebuggerMcpTestHelpers.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

const writeProvider = async (path: string, output: string): Promise<void> => {
  await writeFile(
    path,
    `#!${process.execPath}\nprocess.stdout.write('${output}');\n`,
  );
  await chmod(path, 0o755);
};

const connectProviderClient = (options: {
  readonly directory: string;
  readonly clientName: string;
  readonly configuredProvider: string;
  readonly providerEnvironment?: { REA_R2_COMMAND: string };
}) =>
  createProviderEnvironmentMcpHarness({
    directory: options.directory,
    clientName: options.clientName,
    serverOptions: {
      environment: { REA_R2_COMMAND: options.configuredProvider },
      ...(options.providerEnvironment === undefined
        ? {}
        : { providerEnvironment: options.providerEnvironment }),
    },
  });

const executeRadare2Command = async (
  client: Client,
  artifact: string,
): Promise<Awaited<ReturnType<Client["callTool"]>>> => {
  const response = await client.callTool({
    name: "execute_radare2_command",
    arguments: { path: artifact, command: "iI" },
  });
  expect(response.isError).not.toBe(true);
  return response;
};

it("uses the captured server environment to resolve reverse-engineering providers", async () => {
  const directory = await createTestTempDirectory("rea-provider-environment-");
  const provider = join(directory, "selected-radare2");
  const artifact = join(directory, "fixture.bin");
  await writeFile(artifact, "fixture");
  await writeProvider(provider, "captured-environment-provider");

  const { client } = await connectProviderClient({
    directory,
    clientName: "reverse-provider-environment",
    configuredProvider: provider,
  });
  const response = await executeRadare2Command(client, artifact);
  expect(response.structuredContent).toMatchObject({
    normalized_result: { stdout: "captured-environment-provider" },
  });
});

it("prefers an explicit provider environment over the captured server environment", async () => {
  const directory = await createTestTempDirectory("rea-provider-override-");
  const configured = join(directory, "captured-radare2");
  const override = join(directory, "override-radare2");
  const artifact = join(directory, "fixture.bin");
  await writeFile(artifact, "fixture");
  for (const [path, output] of [
    [configured, "captured"],
    [override, "explicit-override"],
  ] as const) {
    await writeProvider(path, output);
  }
  const { client } = await connectProviderClient({
    directory,
    clientName: "reverse-provider-override",
    configuredProvider: configured,
    providerEnvironment: { REA_R2_COMMAND: override },
  });

  const response = await executeRadare2Command(client, artifact);
  expect(response.structuredContent).toMatchObject({
    normalized_result: { stdout: "explicit-override" },
  });
  expect(JSON.stringify(response.structuredContent)).not.toContain(
    '"captured"',
  );
});

it("snapshots an explicit provider environment when the server is created", async () => {
  const directory = await createTestTempDirectory("rea-provider-snapshot-");
  const configured = join(directory, "captured-radare2");
  const override = join(directory, "explicit-radare2");
  const artifact = join(directory, "fixture.bin");
  await writeFile(artifact, "fixture");
  for (const [path, output] of [
    [configured, "captured"],
    [override, "explicit-snapshot"],
  ] as const) {
    await writeProvider(path, output);
  }
  const providerEnvironment = { REA_R2_COMMAND: override };
  const { client } = await connectProviderClient({
    directory,
    clientName: "reverse-provider-snapshot",
    configuredProvider: configured,
    providerEnvironment,
  });
  providerEnvironment.REA_R2_COMMAND = configured;

  const response = await executeRadare2Command(client, artifact);
  expect(response.structuredContent).toMatchObject({
    normalized_result: { stdout: "explicit-snapshot" },
  });
  expect(JSON.stringify(response.structuredContent)).not.toContain(
    '"captured"',
  );
});

it("passes Radare2 decoder and map inputs as flags before the artifact", async () => {
  const directory = await createTestTempDirectory("rea-radare2-load-mcp-");
  const provider = join(directory, "argv-radare2");
  const artifact = join(directory, "flash.bin");
  await writeFile(artifact, "flash");
  await writeFile(
    provider,
    `#!${process.execPath}\nprocess.stdout.write(JSON.stringify(process.argv.slice(2)));\n`,
  );
  await chmod(provider, 0o755);
  const { client } = await connectProviderClient({
    directory,
    clientName: "reverse-radare2-load-inputs",
    configuredProvider: provider,
  });
  const input = {
    path: artifact,
    command: "e asm.arch; e asm.bits; e asm.cpu; oml",
    asm_arch: "arm",
    asm_bits: 16 as const,
    asm_cpu: "cortexm",
    base_address: "0x08000000",
  };

  const response = await client.callTool({
    name: "execute_radare2_command",
    arguments: input,
  });
  expect(response.isError, JSON.stringify(response.content)).not.toBe(true);
  const radare2Contract = REVERSE_ENGINEERING_TOOL_CONTRACTS.find(
    (contract) => contract.name === "execute_radare2_command",
  );
  if (radare2Contract === undefined)
    throw new Error("execute_radare2_command contract is missing");
  const evidence = radare2Contract.outputSchema.parse(
    response.structuredContent,
  );
  const argv = [
    "-N",
    "-q",
    "-e",
    "scr.color=0",
    "-e",
    "scr.utf8=0",
    "-a",
    "arm",
    "-b",
    "16",
    "-e",
    "asm.cpu=cortexm",
    "-n",
    "-m",
    "0x08000000",
    "-c",
    input.command,
    artifact,
  ];
  expect(JSON.parse(evidence.normalized_result.stdout)).toEqual(argv);
  expect(evidence.parameters).toMatchObject({
    ...input,
    command_arguments: argv,
  });
  expect(evidence.limitations).toEqual(
    expect.arrayContaining([...radare2CommandLimitations(input)]),
  );

  const { tools } = await client.listTools();
  const listed = tools.find((tool) => tool.name === radare2Contract.name);
  // The portable dialect keeps no numeric
  // enum and the compact listing strips property descriptions, so the listed
  // tool description names them, and the call below enforces them. The
  // listing delivers what the advertised projection describes; the projection
  // test owns its wording.
  const description = listed?.description ?? "";
  expect(description).toBe(
    advertiseToolInput(
      radare2Contract.description,
      advertisedInputJsonSchema(radare2Contract),
      COMPACT_INPUT_SCHEMA_PRESENTATION,
    ).description,
  );
  expect(listed?.inputSchema.properties?.asm_bits).toEqual({ type: "number" });
  const admitted = Array.from({ length: 66 }, (_, width) => width).filter(
    (width) =>
      radare2Contract.inputSchema.safeParse({ ...input, asm_bits: width })
        .success,
  );
  expect(admitted).toEqual([4, 8, 16, 32, 64]);
  // The guidance after the contract's own description names asm_bits and
  // exactly the widths the contract admits.
  expect(description.startsWith(radare2Contract.description)).toBe(true);
  const guidance = description.slice(radare2Contract.description.length);
  expect(guidance).toContain("asm_bits");
  expect(guidance.match(/\d+/gu)?.map(Number)).toEqual(admitted);
  const undeclared = await client.callTool({
    name: "execute_radare2_command",
    arguments: { ...input, asm_bits: 17 },
  });
  expect(undeclared.isError).toBe(true);
  expect(parseMcpToolError(undeclared as CallToolResult).error).toMatchObject({
    code: "invalid_request",
    details: {
      operation: "execute_radare2_command",
      issues: [{ path: ["asm_bits"], reason: "invalid_value" }],
    },
  });

  const refused = await client.callTool({
    name: "execute_radare2_command",
    arguments: { ...input, asm_cpu: "cortexm; q" },
  });
  expect(refused.isError).toBe(true);
  expect(parseMcpToolError(refused as CallToolResult).error).toMatchObject({
    code: "invalid_request",
    details: {
      operation: "execute_radare2_command",
      issues: [
        {
          path: ["asm_cpu"],
          reason: "invalid_format",
          message: expect.stringMatching(/^must be a decoder name: /u),
        },
      ],
    },
  });
});
