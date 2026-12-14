import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";

import { createTestTempDirectory } from "../../tests/fixtures/temporaryDirectory.js";
import {
  createDoctorHostFixture as host,
  scopeChecksOf,
} from "./Doctor.fixture.js";
import { runDoctor, systemDoctorHost, type DoctorHost } from "./Doctor.js";

const inspection = (
  id: string,
  registrationEnvironment: Readonly<Record<string, string>>,
  available = true,
) => ({
  id,
  configured: true,
  available,
  providerVersion: null,
  registrationEnvironment,
  checks: [],
});
const recordingHost = (overrides: Partial<DoctorHost>) => {
  const requested: Readonly<Record<string, string>>[] = [];
  return {
    requested,
    host: host({
      clientRegistrations: (_clients, providerSettings) => {
        requested.push(providerSettings ?? {});
        return Promise.resolve([
          {
            client: "cursor",
            config_path: "/home/user/.cursor/mcp.json",
            command_identity: "owned",
            command: ["/current/r2rea", "mcp"],
            state: "aligned",
            remediation: null,
            provider_settings: {
              unrecorded: ["REA_R2_COMMAND"],
              differing: [],
              unresolved: [],
            },
          },
        ]);
      },
      ...overrides,
    }),
  };
};
const selectedProviders = {
  providerInspections: () =>
    Promise.resolve([
      inspection("radare2", { REA_R2_COMMAND: "/opt/radare2" }),
      inspection("adb", { REA_ADB_PATH: "/opt/adb" }, false),
    ]),
};
const CHECK = "registration_environment:cursor";

it("compares only settings an available provider relied on", async () => {
  const { host: selectedHost, requested } = recordingHost(selectedProviders);
  await runDoctor(undefined, selectedHost);
  expect(requested).toEqual([
    {
      REA_R2_COMMAND: "/opt/radare2",
    },
  ]);
});

it.each([
  [{ providers: ["radare2"] }, true],
  [{ clients: ["cursor"] }, true],
  [{ clients: ["codex"] }, false],
  [{ providers: ["adb"] }, false],
  [{ skill: true }, false],
])("follows the selected scope %j", async (scope, selected) => {
  const report = await runDoctor(
    undefined,
    recordingHost(selectedProviders).host,
    scope,
  );
  const inScope = scopeChecksOf(report).some(({ name }) => name === CHECK);
  expect(inScope).toBe(selected);
  expect(report.informational_checks.some(({ name }) => name === CHECK)).toBe(
    !selected,
  );
});

it("does not gate health or name unaffected providers", async () => {
  const report = await runDoctor(
    undefined,
    recordingHost(selectedProviders).host,
    { providers: ["radare2"] },
  );
  expect(report.healthy).toBe(true);
  expect(report.checks).toContainEqual(
    expect.objectContaining({
      name: CHECK,
      ok: true,
      classification: "unknown",
      details: { effective_environment: "unknown", providers: ["radare2"] },
    }),
  );
});

it("compares a caller selection as setup spells it", async () => {
  const home = await createTestTempDirectory("rea-doctor-spelling-");
  await writeFile(
    join(home, ".claude.json"),
    JSON.stringify({
      mcpServers: {
        r2rea: {
          command: "/current/r2rea",
          args: ["mcp"],
          env: {
            REA_R2_COMMAND: "/selected/alias",
          },
        },
      },
    }),
  );
  const system = systemDoctorHost({
    environment: { HOME: home, REA_R2_COMMAND: "/selected/alias" },
  });
  const statuses = await system.clientRegistrations?.(["claude_code"], {
    REA_R2_COMMAND: "/observed/bin/radare2",
  });
  await system.close?.();
  expect(statuses?.[0]?.client).toBe("claude_code");
  expect(statuses?.[0]).not.toHaveProperty("provider_settings");
});

it("states each comparison result without a claim it did not establish", async () => {
  const report = await runDoctor(
    undefined,
    host({
      clientRegistrations: () =>
        Promise.resolve([
          {
            client: "cursor",
            config_path: "/cursor.json",
            command_identity: "owned",
            command: ["/current/r2rea", "mcp"],
            state: "aligned",
            remediation: null,
            provider_settings: {
              unrecorded: [],
              differing: ["JAVA_HOME"],
              unresolved: ["REA_R2_COMMAND"],
            },
          },
        ]),
    }),
  );
  const check = report.checks.find(({ name }) => name === CHECK);
  expect(check).toMatchObject({
    classification: "unknown",
    details: { effective_environment: "unknown" },
  });
  expect(check?.detail).toContain(
    "what the server cursor starts receives is unknown",
  );
  expect(check?.detail).toContain("It records other values for JAVA_HOME.");
  expect(check?.detail).toContain("REA could not resolve its REA_R2_COMMAND.");
  expect(check?.detail).not.toContain("does not record");
});
