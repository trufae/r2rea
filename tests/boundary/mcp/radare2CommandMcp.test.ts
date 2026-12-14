import { expect, it } from "vitest";
import { contractsForToolFamilies } from "../../../src/contracts/toolFamilies.js";
import { CLI_COMMAND_NAMES } from "../../../src/contracts/catalog/catalogIdentity.js";
import { RADARE2_OPERATIONS } from "../../../src/domain/radare2Operations.js";

import { TestReverseEngineeringService as ReverseEngineeringService } from "../../support/reverseEngineeringService.js";
import { ownedOutput } from "../../support/reverseEngineeringCompositionFixtures.js";
import { ok } from "../../../src/domain/result.js";
import type { ExternalMutationAdmission } from "../../../src/server/externalMutationAdmission.js";
import {
  createReverseEngineeringMcpHarness,
  invokeWithLiveSignal,
  registerReverseEngineeringTools,
} from "../../support/reverseEngineeringMcpHarness.js";

it("publishes the radare2 workflows without exposing retired tools through family selection", () => {
  const contracts = contractsForToolFamilies(undefined);
  const names = contracts.map(({ name }) => name);
  expect(names).toEqual(
    expect.arrayContaining([
      ...RADARE2_OPERATIONS,
      "inspect_adb_client",
      "decode_android_resources",
      "inspect_with_radare2",
      "execute_radare2_command",
      "compare_with_radiff2",
      "open_binary",
      "binary_session",
    ]),
  );
  expect(contractsForToolFamilies(new Set(["frida"]))).toEqual([]);
  expect(contractsForToolFamilies(new Set(["native", "frida"]))).toEqual(
    contractsForToolFamilies(new Set(["native"])),
  );
  for (const operation of [
    "set_comment",
    "set_inline_comment",
    "annotate_native_function",
    "inspect_android_package",
    "inspect_android_class",
    "inspect_android_jni_bindings",
    "inspect_android_method",
    "search_android_classes",
    "trace_android_references",
    "inspect_wasm_artifact",
    "compare_wasm_interfaces",
  ]) {
    expect(names).not.toContain(operation);
  }
  expect(CLI_COMMAND_NAMES).toContain("decompile");
  expect(CLI_COMMAND_NAMES).toContain("execute-radare2-command");
  const retired =
    /(?:^|[-_])(?:ghidra|jadx|wabt|ida|kuna|hopper|rizin|cutter|frida|objdump|gdb|jeb)(?:[-_]|$)/iu;
  expect(
    [...names, ...CLI_COMMAND_NAMES].filter((name) => retired.test(name)),
  ).toEqual([]);
});

it("returns radare2 evidence through the MCP tool", async () => {
  const { server, handler } = createReverseEngineeringMcpHarness();
  const service = new ReverseEngineeringService({
    runOwned: async () => ownedOutput("r2 output"),
  });
  registerReverseEngineeringTools(server, service);
  const invoke = handler("execute_radare2_command");

  const response = (await invokeWithLiveSignal(invoke, {
    path: "package.json",
    command: "ij",
  })) as {
    readonly isError?: boolean;
    readonly structuredContent?: Readonly<Record<string, unknown>>;
  };

  expect(response.isError).not.toBe(true);
  expect(JSON.stringify(response.structuredContent).includes('"radare2"')).toBe(
    true,
  );
  expect(JSON.stringify(response.structuredContent)).toContain("r2 output");
});

it("reports a missing radare2 executable as an unavailable capability", async () => {
  const { server, handler } = createReverseEngineeringMcpHarness();
  const service = new ReverseEngineeringService({
    environment: { REA_R2_COMMAND: "/nonexistent/radare2" },
  });
  registerReverseEngineeringTools(server, service);
  const invoke = handler("execute_radare2_command");

  const response = (await invokeWithLiveSignal(invoke, {
    path: "package.json",
    command: "ij",
  })) as {
    readonly isError?: boolean;
    readonly structuredContent?: {
      readonly error?: {
        readonly code?: string;
        readonly details?: Readonly<Record<string, unknown>>;
      };
    };
  };

  expect(response.isError).toBe(true);
  expect(response.structuredContent?.error?.code).toBe(
    "capability_unavailable",
  );
  expect(response.structuredContent?.error?.details).toMatchObject({
    provider_id: "radare2",
  });
});

it("admits radare2 mutation through the bound session before dispatch", async () => {
  const { server, handler } = createReverseEngineeringMcpHarness();
  const events: string[] = [];
  const service = new ReverseEngineeringService({
    runOwned: async () => {
      events.push("dispatch");
      return ownedOutput("r2 output");
    },
  });
  const session: ExternalMutationAdmission = {
    withAdmittedExternalMutation: async (_path, _signal, operation) => {
      events.push("admit");
      return ok(await operation());
    },
  };
  registerReverseEngineeringTools(server, service, { session });
  const invoke = handler("execute_radare2_command");

  await invoke(
    { path: "package.json", command: "ij" },
    { mcpReq: { signal: new AbortController().signal } },
  );

  expect(events).toEqual(["admit", "dispatch"]);
});

it("passes the radare2 operation name to admitted external mutations", async () => {
  const { server, handler } = createReverseEngineeringMcpHarness();
  const service = new ReverseEngineeringService({
    runOwned: async () => ownedOutput("r2 output"),
  });
  const admittedNames: Array<string | undefined> = [];
  const session: ExternalMutationAdmission = {
    withAdmittedExternalMutation: async (
      _path,
      _signal,
      operation,
      _completionFailure,
      operationName,
    ) => {
      admittedNames.push(operationName);
      return ok(await operation());
    },
  };
  registerReverseEngineeringTools(server, service, { session });
  const invoke = handler("execute_radare2_command");

  await invokeWithLiveSignal(invoke, { path: "package.json", command: "ij" });

  expect(admittedNames).toEqual(["execute_radare2_command"]);
});
