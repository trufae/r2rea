import { HOST_PLATFORM } from "../../../src/platform/HostPlatform.js";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

import { supportedClientRegistrationProfile } from "../../fixtures/clientRegistrationProfile.js";
import type { ClientConfigurationDocument } from "../../../src/application/ClientConfigurationDocument.js";
import { recordedProviderSettings } from "../../../src/application/ClientRegistrationEnvironment.js";
import { readClientRegistrationStatuses } from "../../../src/application/ClientRegistrationStatus.js";
import { PRODUCT_IDENTITY } from "../../../src/identity.js";
import { CURRENT_ENTRYPOINT_PATH } from "../../../src/process/CurrentEntrypointPath.js";
import { clearClientLocationEnvironment } from "../../fixtures/clientEnvironment.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

beforeEach(clearClientLocationEnvironment);
afterEach(() => {
  vi.unstubAllEnvs();
});

const jsonRegistrationDocument = (
  servers: ClientConfigurationDocument["servers"],
): ClientConfigurationDocument => ({
  document: { mcpServers: servers },
  servers,
  serversPath: ["mcpServers"],
  dialect: "json",
  environmentKey: "env",
  legacyServers: {},
});

const selected = {
  REA_RADIFF2_COMMAND: "/opt/radare2",
  JAVA_HOME: "/opt/jdk",
};
const entry = (env: unknown) =>
  JSON.stringify({
    mcpServers: {
      r2rea: {
        command: process.execPath,
        args: [CURRENT_ENTRYPOINT_PATH, "mcp"],
        ...(env === undefined ? {} : { env }),
      },
    },
  });
const readClaudeCode = async (env: unknown) => {
  const home = await createTestTempDirectory("rea-recorded-settings-");
  await writeFile(join(home, ".claude.json"), entry(env));
  const [status] = await readClientRegistrationStatuses(
    home,
    CURRENT_ENTRYPOINT_PATH,
    {
      platform: HOST_PLATFORM.platform,
      environment: {},
      providerSettings: selected,
    },
  );
  return status;
};

it.each([
  [
    "a registration with no environment map",
    undefined,
    {
      unrecorded: ["JAVA_HOME", "REA_RADIFF2_COMMAND"],
      differing: [],
      unresolved: [],
    },
  ],
  [
    "a registration recording only part of the selection",
    { REA_RADIFF2_COMMAND: "/opt/radare2" },
    { unrecorded: ["JAVA_HOME"], differing: [], unresolved: [] },
  ],
  [
    "a registration recording another value",
    { REA_RADIFF2_COMMAND: "/opt/other", JAVA_HOME: "/opt/jdk" },
    { unrecorded: [], differing: ["REA_RADIFF2_COMMAND"], unresolved: [] },
  ],
])("reports names only for %s", async (_label, env, provider_settings) => {
  expect(await readClaudeCode(env)).toMatchObject({
    client: "claude_code",
    provider_settings,
  });
});

it.each([
  ["a non-string value", { REA_RADIFF2_COMMAND: 1 }],
  ["a peer setting the runtime parser rejects", { REA_LOG_LEVEL: "shout" }],
])(
  "leaves a malformed map with %s to the invalid registration result",
  async (_label, env) => {
    const status = await readClaudeCode(env);
    expect(status?.state).toBe("invalid");
    expect(status).not.toHaveProperty("provider_settings");
  },
);

it("omits the comparison when the registration records the selection", async () => {
  expect(await readClaudeCode(selected)).not.toHaveProperty(
    "provider_settings",
  );
});

it("keeps recorded values out of the status", async () => {
  const status = await readClaudeCode({
    REA_RADIFF2_COMMAND: "/recorded/secret-path",
  });
  expect(status?.provider_settings?.differing).toEqual(["REA_RADIFF2_COMMAND"]);
  expect(JSON.stringify(status)).not.toContain("/recorded/secret-path");
});

it("does not read the comparison for callers that did not ask", async () => {
  const home = await createTestTempDirectory("rea-recorded-settings-off-");
  await writeFile(join(home, ".claude.json"), entry(undefined));
  const [status] = await readClientRegistrationStatuses(
    home,
    CURRENT_ENTRYPOINT_PATH,
    { platform: HOST_PLATFORM.platform, environment: {} },
  );
  expect(status).not.toHaveProperty("provider_settings");
});

it("retains the comparison on a stale launcher, which setup can still repair", async () => {
  const home = await createTestTempDirectory("rea-recorded-settings-stale-");
  await writeFile(
    join(home, ".claude.json"),
    JSON.stringify({
      mcpServers: {
        r2rea: {
          command: "npx",
          args: ["-y", PRODUCT_IDENTITY.registrationPackageSpecifier, "mcp"],
        },
      },
    }),
  );
  const [status] = await readClientRegistrationStatuses(
    home,
    "/current/r2rea",
    {
      platform: HOST_PLATFORM.platform,
      environment: {},
      providerSettings: selected,
    },
  );
  expect(status).toMatchObject({
    state: "stale",
    provider_settings: { unrecorded: ["JAVA_HOME", "REA_RADIFF2_COMMAND"] },
  });
});

it("reads Codex's environment table", async () => {
  const home = await createTestTempDirectory("rea-recorded-settings-codex-");
  await mkdir(join(home, ".codex"));
  await writeFile(
    join(home, ".codex/config.toml"),
    `[mcp_servers.r2rea]\ncommand = ${JSON.stringify(process.execPath)}\nargs = [${JSON.stringify(CURRENT_ENTRYPOINT_PATH)}, "mcp"]\nstartup_timeout_sec = 30\ntool_timeout_sec = 3600\n[mcp_servers.r2rea.env]\nREA_RADIFF2_COMMAND = "/opt/radare2"\n`,
  );
  const [status] = await readClientRegistrationStatuses(
    home,
    CURRENT_ENTRYPOINT_PATH,
    {
      platform: HOST_PLATFORM.platform,
      environment: {},
      providerSettings: selected,
    },
  );
  expect(status).toMatchObject({
    client: "codex",
    provider_settings: {
      unrecorded: ["JAVA_HOME"],
      differing: [],
      unresolved: [],
    },
  });
});

it("reads OpenCode's differently named environment member", async () => {
  const home = await createTestTempDirectory("rea-recorded-settings-open-");
  await mkdir(join(home, ".config/opencode"), { recursive: true });
  await writeFile(
    join(home, ".config/opencode/opencode.json"),
    JSON.stringify({
      mcp: {
        r2rea: {
          type: "local",
          command: [process.execPath, CURRENT_ENTRYPOINT_PATH, "mcp"],
          environment: { JAVA_HOME: "/opt/jdk" },
        },
      },
    }),
  );
  const [status] = await readClientRegistrationStatuses(
    home,
    CURRENT_ENTRYPOINT_PATH,
    {
      platform: HOST_PLATFORM.platform,
      environment: {},
      providerSettings: selected,
    },
  );
  expect(status).toMatchObject({
    client: "opencode",
    provider_settings: {
      unrecorded: ["REA_RADIFF2_COMMAND"],
      differing: [],
      unresolved: [],
    },
  });
});

it("reads the effective view of layered OpenCode files", async () => {
  const home = await createTestTempDirectory("rea-recorded-settings-layer-");
  await mkdir(join(home, ".config/opencode"), { recursive: true });
  const layer = (environment: Readonly<Record<string, string>>) =>
    JSON.stringify({
      mcp: {
        r2rea: {
          type: "local",
          command: [process.execPath, CURRENT_ENTRYPOINT_PATH, "mcp"],
          environment,
        },
      },
    });
  const override = join(home, "override.json");
  await writeFile(
    join(home, ".config/opencode/opencode.json"),
    layer({ JAVA_HOME: "/opt/jdk" }),
  );
  await writeFile(override, layer({ REA_RADIFF2_COMMAND: "/opt/radare2" }));
  const statuses = await readClientRegistrationStatuses(
    home,
    CURRENT_ENTRYPOINT_PATH,
    {
      platform: HOST_PLATFORM.platform,
      environment: { OPENCODE_CONFIG: override },
      providerSettings: selected,
    },
  );
  expect(
    statuses.find(({ client }) => client === "opencode"),
  ).not.toHaveProperty("provider_settings");
});

it("keeps a Cordis expression unresolved instead of absent or different", async () => {
  const home = await createTestTempDirectory("rea-recorded-settings-dsh-");
  await mkdir(join(home, ".dsh"));
  await writeFile(
    join(home, ".dsh/cordis.patch.yml"),
    `- insert:
    - id: r2rea-mcp
      name: "@deepseek-ai/dsh-mcp-client"
      config:
        serverName: r2rea
        transport: stdio
        command: ${JSON.stringify(process.execPath)}
        args: [${JSON.stringify(CURRENT_ENTRYPOINT_PATH)}, mcp]
        env:
          REA_RADIFF2_COMMAND: !!js process.env.REA_RADIFF2_COMMAND
          JAVA_HOME: /opt/other
`,
  );
  const statuses = await readClientRegistrationStatuses(
    home,
    CURRENT_ENTRYPOINT_PATH,
    { environment: {}, platform: "linux", providerSettings: selected },
  );
  expect(statuses.find((status) => status.client === "dsh")).toMatchObject({
    provider_settings: {
      unrecorded: [],
      differing: ["JAVA_HOME"],
      unresolved: ["REA_RADIFF2_COMMAND"],
    },
  });
});

it("folds recorded environment names on Windows", () => {
  const servers = {
    r2rea: { env: { java_home: "/opt/jdk" } },
  };
  const parsed = jsonRegistrationDocument(servers);
  expect(
    recordedProviderSettings(parsed, undefined, selected, "win32"),
  ).toEqual({
    unrecorded: ["REA_RADIFF2_COMMAND"],
    differing: [],
    unresolved: [],
  });
  expect(
    recordedProviderSettings(parsed, undefined, selected, "linux"),
  ).toEqual({
    unrecorded: ["JAVA_HOME", "REA_RADIFF2_COMMAND"],
    differing: [],
    unresolved: [],
  });
  expect(
    recordedProviderSettings(parsed, undefined, {}, "linux"),
  ).toBeUndefined();
});

it("compares selected Windows aliases once using the winning caller spelling", () => {
  const servers = { r2rea: { env: { JAVA_HOME: "/opt/jdk" } } };
  const observed: [string, string][] = [];
  const owned: [string, string][] = [];
  expect(
    recordedProviderSettings(
      jsonRegistrationDocument(servers),
      undefined,
      { JAVA_HOME: "/overridden", java_home: "/opt/jdk" },
      "win32",
      (name, value) => {
        owned.push([name, value]);
        return true;
      },
      (name, value) => observed.push([name, value]),
    ),
  ).toEqual({
    unrecorded: [],
    differing: [],
    unresolved: [],
    owned: ["java_home"],
  });
  expect(observed).toEqual([["java_home", "/opt/jdk"]]);
  expect(owned).toEqual(observed);
});

it("does not treat a map it could not read as absent", () => {
  const servers = { r2rea: { env: { REA_RADIFF2_COMMAND: 1 } } };
  expect(
    recordedProviderSettings(
      jsonRegistrationDocument(servers),
      undefined,
      selected,
      "linux",
    ),
  ).toEqual({
    unrecorded: [],
    differing: [],
    unresolved: ["JAVA_HOME", "REA_RADIFF2_COMMAND"],
  });
});

it("does not classify an unresolved Qwen expression as a differing literal", () => {
  const servers = { r2rea: { env: { REA_R2_COMMAND: "${R2}" } } };
  const parsed = jsonRegistrationDocument(servers);
  expect(
    recordedProviderSettings(
      parsed,
      {
        name: "qwen_code",
        registrationProfile: supportedClientRegistrationProfile("qwen_code"),
      },
      { REA_R2_COMMAND: "/opt/radare2" },
      "linux",
    ),
  ).toEqual({
    unrecorded: [],
    differing: [],
    unresolved: ["REA_R2_COMMAND"],
  });
});
