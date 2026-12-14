import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { SUPPORTED_NODE_VERSION_PROSE } from "../domain/runtimeVersion.js";
import type { ClientRegistrationStatus } from "./ClientRegistrationStatus.js";
import {
  createDoctorHostFixture as host,
  scopeChecksOf,
} from "./Doctor.fixture.js";
import { runDoctor, systemDoctorHost, type DoctorHost } from "./Doctor.js";

const configurationHost = (
  environment: Readonly<NodeJS.ProcessEnv>,
): DoctorHost => ({
  ...systemDoctorHost({ environment: { ...environment } }),
  ...host({
    providerInspections: async () => [
      {
        id: "radare2",
        configured: true,
        available: true,
        providerVersion: "6.1.0",
        registrationEnvironment: {},
        checks: [],
      },
    ],
    installationLaunchers: () => Promise.resolve([]),
    clientRegistrations: () => Promise.resolve([]),
  }),
});

describe("doctor native analysis configuration", () => {
  it.each([
    ["REA_ANALYSIS_PROVIDER", "Radare2"],
    ["REA_REGEX_MATCHING_DEADLINE_MS", "0"],
    ["REA_BRIDGE_MAX_REQUEST_BYTES", "7463"],
    ["REA_CAPTURE_DECODER_OLD_GENERATION_MIB", "7"],
    ["REA_REGEX_WORKER_HEAP_REQUEST_MIB", "6"],
    ["REA_MCP_INITIALIZE_BUDGET_MS", "0"],
    ["REA_MCP_TOOLS_LIST_BUDGET_MS", "0"],
    ["REA_MCP_FIRST_CATALOG_BUDGET_MS", "0"],
    ["REA_MCP_DOCTOR_DEADLINE_MS", "0"],
    ["REA_SWIFTC_COMPILE_TIMEOUT_MS", "0"],
    ["REA_LOG_LEVEL", "verbose"],
  ] as const)(
    "rejects %s before scoped Radare2 readiness reports success",
    async (setting, value) => {
      const result = await runDoctor(
        undefined,
        configurationHost({ [setting]: value }),
        { providers: ["radare2"] },
      );

      expect(result.healthy).toBe(false);
      expect(result.environment_healthy).toBe(false);
      expect(scopeChecksOf(result)).toContainEqual(
        expect.objectContaining({
          name: `runtime-configuration:${setting}`,
          ok: false,
          classification: "config_drift",
          detail: expect.stringContaining(setting),
          remediation: expect.stringContaining(setting),
          details: { setting },
        }),
      );
    },
  );

  it("keeps a lowercase provider preference ready for the selected engine", async () => {
    const result = await runDoctor(
      undefined,
      configurationHost({ REA_ANALYSIS_PROVIDER: "radare2" }),
      { providers: ["radare2"] },
    );

    expect(result.healthy).toBe(true);
    expect(
      result.checks.some(({ name }) =>
        name.startsWith("runtime-configuration:"),
      ),
    ).toBe(false);
  });

  it("keeps an invalid native setting informational when nothing starts MCP", async () => {
    const result = await runDoctor(
      undefined,
      configurationHost({ REA_REGEX_MATCHING_DEADLINE_MS: "abc" }),
      { providers: [] },
    );

    expect(result.healthy).toBe(true);
    expect(result.environment_healthy).toBe(false);
    expect(scopeChecksOf(result).map(({ name }) => name)).not.toContain(
      "runtime-configuration:REA_REGEX_MATCHING_DEADLINE_MS",
    );
    expect(result.informational_checks).toContainEqual(
      expect.objectContaining({
        name: "runtime-configuration:REA_REGEX_MATCHING_DEADLINE_MS",
        ok: false,
      }),
    );
  });
});

describe("doctor MCP startup readiness", () => {
  const alignedCodex: ClientRegistrationStatus = {
    client: "codex",
    config_path: "/home/user/.codex/config.toml",
    command_identity: "owned",
    command: ["/current/rea", "mcp"],
    state: "aligned",
    remediation: null,
  };
  const selectedHost = (
    environment: Readonly<NodeJS.ProcessEnv>,
  ): DoctorHost => ({
    ...configurationHost(environment),
    clientRegistrations: () => Promise.resolve([alignedCodex]),
  });

  const deadline = "runtime-configuration:REA_REGEX_MATCHING_DEADLINE_MS";
  const logLevel = "runtime-configuration:REA_LOG_LEVEL";
  const invalidDeadline = { REA_REGEX_MATCHING_DEADLINE_MS: "abc" };
  it.each([
    {
      kind: "registered client with invalid native settings",
      scope: { clients: ["codex"] },
      environment: invalidDeadline,
      required: [deadline],
      advisory: [],
    },
    {
      kind: "skill with invalid process and native settings",
      scope: { skill: true },
      environment: { ...invalidDeadline, REA_LOG_LEVEL: "verbose" },
      required: [logLevel],
      advisory: [deadline],
    },
    {
      kind: "skill with only invalid native settings",
      scope: { skill: true },
      environment: invalidDeadline,
      required: [],
      advisory: [deadline],
    },
  ])(
    "reports startup admission for $kind",
    async ({ scope, environment, required, advisory }) => {
      const result = await runDoctor(
        undefined,
        selectedHost(environment),
        scope,
      );
      const startupFailures = (checks: typeof result.checks) =>
        checks
          .filter(
            ({ name, ok }) => !ok && name.startsWith("runtime-configuration:"),
          )
          .map(({ name }) => name);

      expect(result.healthy).toBe(required.length === 0);
      expect(startupFailures(scopeChecksOf(result))).toEqual(required);
      expect(startupFailures(result.informational_checks)).toEqual(advisory);
      if (scope.clients !== undefined)
        expect(scopeChecksOf(result)).toContainEqual(
          expect.objectContaining({ name: "registration:codex", ok: true }),
        );
    },
  );
});

describe("doctor runtime check", () => {
  it("reports Node 20 as unsupported", async () => {
    const result = await runDoctor(
      undefined,
      host({ runtime: { id: "node", version: "20.1.0" } }),
    );

    expect(result.healthy).toBe(false);
    expect(result.checks).toContainEqual(
      expect.objectContaining({
        name: "node",
        ok: false,
        detail: "20.1.0",
        details: { runtime: "node", version: "20.1.0" },
        classification: "missing_dependency",
      }),
    );
  });

  it.each([
    { compatibility: "26.12.1", ok: true },
    { compatibility: "22.14.0", ok: false },
    { compatibility: "25.0.0", ok: true },
  ])(
    "identifies Bun and admits it by Node.js compatibility $compatibility",
    async ({ compatibility, ok }) => {
      const result = await runDoctor(
        undefined,
        host({
          runtime: {
            id: "bun",
            version: "1.4.2",
            nodeCompatibilityVersion: compatibility,
          },
        }),
      );

      expect(result.checks).toContainEqual(
        expect.objectContaining({
          name: "node",
          ok,
          classification: ok ? "healthy" : "missing_dependency",
          details: {
            runtime: "bun",
            version: "1.4.2",
            node_compatibility_version: compatibility,
          },
        }),
      );
    },
  );
});

it.each([
  undefined,
  "",
  "not-a-version",
  "14garbage",
  "14.garbage",
  "14.",
  "14.0\n",
  "99999999999999999",
])("retains unknown host support for macOS probe value %s", async (version) => {
  const result = await runDoctor(
    undefined,
    host({ macosVersion: () => Promise.resolve(version) }),
  );
  expect(result.checks).toContainEqual(
    expect.objectContaining({
      name: "host",
      ok: false,
      classification: "unknown",
    }),
  );
});

it.skipIf(process.platform !== "darwin")(
  "reads the macOS version without PATH utilities",
  async () => {
    const system = systemDoctorHost({
      environment: { PATH: "/nonexistent" },
    });
    try {
      expect(await system.macosVersion()).toMatch(/^\d+(?:\.\d+)*$/u);
    } finally {
      await system.close?.();
    }
  },
);

describe("doctor", () => {
  it("returns exact recovery for every failed diagnostic", async () => {
    const result = await runDoctor(
      undefined,
      host({
        runtime: { id: "node", version: "20.0.0" },
        macosVersion: () => Promise.resolve("11.7"),
      }),
    );
    expect(
      Object.fromEntries(
        result.checks.map(({ name, remediation }) => [name, remediation]),
      ),
    ).toEqual({
      node: `Install ${SUPPORTED_NODE_VERSION_PROSE}.`,
      host: "Check your radare2 installation with r2rea doctor --provider radare2 on macOS 12+, Linux or Windows x64.",
    });
  });

  it.each(["11.7"])("rejects unsupported macOS version %s", async (version) => {
    const result = await runDoctor(
      undefined,
      host({ macosVersion: () => Promise.resolve(version) }),
    );
    expect(result.checks).toContainEqual(
      expect.objectContaining({
        name: "host",
        ok: false,
        classification: "unsupported_host",
      }),
    );
  });

  it("admits only the experimental Windows x64 host boundary", async () => {
    const windows = await runDoctor(
      undefined,
      host({
        platform: "win32",
        architecture: "x64",
        macosVersion: () => Promise.resolve(undefined),
      }),
    );
    const arm = await runDoctor(
      undefined,
      host({
        platform: "win32",
        architecture: "arm64",
        macosVersion: () => Promise.resolve(undefined),
      }),
    );

    expect(windows.checks.find(({ name }) => name === "host")).toMatchObject({
      ok: true,
      detail: "win32 x64",
    });
    expect(arm.checks.find(({ name }) => name === "host")).toMatchObject({
      ok: false,
      detail: "win32 arm64",
    });
  });
});

describe("doctor installation identity", () => {
  it("names each stale or missing skill destination and its exact repair selection", async () => {
    const result = await runDoctor(
      undefined,
      host({
        installedSkillIdentity: () =>
          Promise.resolve({
            version: "current-first-copy",
            toolCount: 0,
            canonical: false,
            issues: [
              {
                client: "claude_code",
                path: "/home/.claude/skills/rea",
                kind: "stale",
                detail: "Selected skill copy is stale",
              },
              {
                client: "shared",
                path: "/home/.agents/skills/rea",
                kind: "missing",
                detail: "Selected skill copy is missing",
              },
            ],
          }),
      }),
    );
    expect(result.identity?.skill).toMatchObject({ state: "stale" });
    expect(result.identity?.skill.remediation).toContain(
      "r2rea setup --skill-client claude_code --skill",
    );
    expect(result.identity?.skill.remediation).toContain(
      "r2rea setup --skill-client shared --skill",
    );
    expect(result.identity?.skill.remediation).toContain(
      "/home/.claude/skills/rea",
    );
    expect(result.identity?.skill.remediation).toContain(
      "/home/.agents/skills/rea",
    );
  });

  it("distinguishes stale skills, path shadowing, and unobservable live state", async () => {
    const result = await runDoctor(
      undefined,
      host({
        installationLaunchers: () =>
          Promise.resolve(
            ["/usr/local/bin", "/home/user/bin"].map((installation) => ({
              path: `${installation}/rea`,
              installation,
            })),
          ),
        installedSkillIdentity: () =>
          Promise.resolve({
            version: "10",
            toolCount: null,
            canonical: false,
          }),
      }),
    );

    expect(result.identity).toMatchObject({
      live_server: { state: "unknown" },
      installations: { state: "multiple" },
      skill: {
        installed_version: "10",
        state: "stale",
        remediation: expect.stringMatching(/rea setup.*update.*skill/i),
      },
    });
  });
  it("reports a missing installed skill as unhealthy", async () => {
    const result = await runDoctor(
      undefined,
      host({ installedSkillIdentity: () => Promise.resolve(undefined) }),
    );

    expect(result.healthy).toBe(false);
    expect(result.identity?.skill).toMatchObject({
      state: "missing",
      remediation: expect.stringMatching(/rea setup.*update.*skill/i),
    });
    expect(result.checks).toContainEqual({
      name: "skill:identity",
      ok: false,
      classification: "config_drift",
      detail: expect.stringMatching(/skill identity.*missing/i),
      remediation: result.identity?.skill.remediation,
    });
  });
  it("classifies an unreadable installed skill as unknown, not drift", async () => {
    const result = await runDoctor(
      undefined,
      host({
        installedSkillIdentity: () =>
          Promise.resolve({
            version: null,
            toolCount: null,
            canonical: false,
            issues: [
              {
                client: "shared",
                path: "/home/.agents/skills/rea",
                kind: "unreadable",
                detail: "Selected skill copy could not be read",
              },
            ],
          }),
      }),
    );

    expect(result.identity?.skill).toMatchObject({ state: "unknown" });
    expect(result.checks).toContainEqual(
      expect.objectContaining({
        name: "skill:identity",
        ok: false,
        classification: "unknown",
      }),
    );
  });
  it("reports stale client registration paths without claiming live state", async () => {
    const result = await runDoctor(
      undefined,
      host({
        clientRegistrations: () =>
          Promise.resolve([
            {
              client: "codex",
              config_path: "/home/user/.codex/config.toml",
              command_identity: "owned",
              command: ["/old/rea", "mcp"],
              state: "stale",
              remediation:
                "Run r2rea setup to refresh this registration, then restart the client.",
            },
          ]),
      }),
    );

    expect(result.healthy).toBe(false);
    expect(result.identity).toMatchObject({
      live_server: { state: "unknown" },
      registrations: [{ client: "codex", state: "stale" }],
    });
    expect(result.checks).toContainEqual(
      expect.objectContaining({
        name: "registration:codex",
        classification: "config_drift",
      }),
    );
  });
});

describe("doctor scoped readiness", () => {
  it("checks explicitly selected skill destinations independently of registrations", async () => {
    const selected: (readonly string[] | undefined)[] = [];
    const result = await runDoctor(
      undefined,
      host({
        clientRegistrations: () => Promise.resolve([]),
        installedSkillIdentity: (clients) => {
          selected.push(clients);
          return Promise.resolve({
            version: "stale",
            toolCount: 0,
            canonical: false,
          });
        },
      }),
      {
        clients: [],
        skillClients: ["claude_code", "claude_code"],
        skill: true,
      },
    );

    expect(selected).toEqual([["claude_code"]]);
    expect(result.scope).toMatchObject({
      mode: "explicit",
      clients: [],
      skill_clients: ["claude_code"],
      skill: true,
    });
    expect(result.healthy).toBe(false);
    expect(scopeChecksOf(result).map(({ name }) => name)).toEqual([
      "node",
      "skill:identity",
    ]);
  });

  it("scopes effective readiness to selected clients without hiding drift", async () => {
    const registrations: readonly ClientRegistrationStatus[] = [
      {
        client: "codex",
        config_path: "/home/user/.codex/config.toml",
        command_identity: "owned",
        command: ["/current/rea", "mcp"],
        state: "aligned",
        remediation: null,
      },
      {
        client: "cursor",
        config_path: "/home/user/.cursor/mcp.json",
        command_identity: "unknown",
        command: ["/old/rea", "mcp"],
        state: "unknown",
        remediation: "Run r2rea setup to refresh this registration.",
      },
    ];
    const scoped = await runDoctor(
      undefined,
      host({ clientRegistrations: () => Promise.resolve(registrations) }),
      { clients: ["codex"] },
    );

    expect(scoped).toMatchObject({
      healthy: true,
      environment_healthy: false,
      scope: { mode: "explicit", clients: ["codex"] },
    });
    expect(scoped.scope_checks).toContainEqual(
      expect.objectContaining({ name: "registration:codex", ok: true }),
    );
    expect(scoped.informational_checks).toContainEqual(
      expect.objectContaining({
        name: "registration:cursor",
        ok: false,
        classification: "unknown",
      }),
    );

    const staleSelected = await runDoctor(
      undefined,
      host({ clientRegistrations: () => Promise.resolve(registrations) }),
      { clients: ["cursor"] },
    );
    expect(staleSelected.healthy).toBe(false);
  });
});

it("reports project-scoped client registrations in doctor identity and check details", async () => {
  const registrations: ClientRegistrationStatus[] = [
    {
      client: "pi",
      config_path: "/project/.pi/mcp.json",
      scope: "project",
      command: ["/current/rea", "mcp"],
      command_identity: "owned",
      state: "aligned",
      remediation: null,
    },
  ];
  const report = await runDoctor(
    undefined,
    host({ clientRegistrations: () => Promise.resolve(registrations) }),
    { clients: ["pi"] },
  );
  expect(report).toMatchObject({
    healthy: true,
    identity: {
      registrations: [
        expect.objectContaining({
          client: "pi",
          scope: "project",
          config_path: "/project/.pi/mcp.json",
          state: "aligned",
        }),
      ],
    },
  });
  expect(scopeChecksOf(report)).toContainEqual(
    expect.objectContaining({
      name: "registration:pi",
      ok: true,
      classification: "healthy",
      detail: "/project/.pi/mcp.json",
      details: { scope: "project" },
    }),
  );
});

it("keeps a caller-selected short timeout healthy and reports its advisory as informational", async () => {
  const result = await runDoctor(
    undefined,
    host({
      clientRegistrations: () =>
        Promise.resolve([
          {
            client: "kimi",
            config_path: "/home/user/.kimi-code/mcp.json",
            command_identity: "owned",
            command: ["/current/rea", "mcp"],
            state: "aligned",
            remediation: null,
            advisory: "The configured toolTimeoutMs is shorter than startup.",
          },
        ]),
    }),
    { clients: ["kimi"] },
  );

  expect(result.healthy).toBe(true);
  expect(scopeChecksOf(result)).toContainEqual(
    expect.objectContaining({ name: "registration:kimi", ok: true }),
  );
  expect(result.informational_checks).toContainEqual(
    expect.objectContaining({
      name: "registration_timeout:kimi",
      ok: true,
      detail: "The configured toolTimeoutMs is shorter than startup.",
    }),
  );
});

describe("Grok Bot readiness", () => {
  it("does not treat a Grok Bot data directory as an aligned registration", async () => {
    const registrations: readonly ClientRegistrationStatus[] = [
      {
        client: "grok_bot",
        config_path: "/home/user/.grokbot",
        command_identity: "unknown",
        command: [],
        state: "manual",
        remediation: "Add the connector from the Grok Bot chat.",
      },
    ];
    const audit = await runDoctor(
      undefined,
      host({ clientRegistrations: () => Promise.resolve(registrations) }),
    );
    expect(audit.checks.map(({ name }) => name)).not.toContain(
      "registration:grok_bot",
    );
    expect(audit.identity?.registrations).toEqual(registrations);

    const scoped = await runDoctor(
      undefined,
      host({ clientRegistrations: () => Promise.resolve(registrations) }),
      { clients: ["grok_bot"] },
    );
    expect(scoped.healthy).toBe(false);
    expect(scoped.scope_checks).toContainEqual(
      expect.objectContaining({
        name: "registration:grok_bot",
        ok: false,
        remediation: "Add the connector from the Grok Bot chat.",
      }),
    );

    const absent = await runDoctor(
      undefined,
      host({ clientRegistrations: () => Promise.resolve([]) }),
      { clients: ["grok_bot"] },
    );
    expect(absent.scope_checks).toContainEqual(
      expect.objectContaining({
        name: "registration:grok_bot",
        ok: false,
        remediation: expect.stringContaining("hosted computer"),
      }),
    );
  });
});

const silentCommand = {
  stdout: "",
  stderr: "",
  stdoutBytes: 0,
  stderrBytes: 0,
};

const NPX_KEY = "af752b9a01234567";
const PNPM_KEY_64 = "a".repeat(64);
const PNPM_KEY_32 = "b".repeat(32);

const POSIX_CACHE_SHIMS = [
  `/__rea_doctor_fixture__/.npm/_npx/${NPX_KEY}/node_modules/.bin/r2rea`,
  `/__rea_doctor_fixture__/custom-cache/dlx/${PNPM_KEY_64}/pkg/node_modules/.bin/r2rea`,
  `/__rea_doctor_fixture__/pnpm-cache/dlx/${PNPM_KEY_64}/19a0bc1-1c/node_modules/.bin/r2rea`,
  `/__rea_doctor_fixture__/custom-cache/dlx/${PNPM_KEY_32}/mip2flf3-5z/node_modules/.bin/r2rea`,
  "/private/tmp/xfs-904b1c07/dlx-74/node_modules/.bin/r2rea",
  "/private/tmp/xfs-100000000/dlx-74/node_modules/.bin/r2rea",
  "/private/tmp/xfs-0a1b2c3d/r2rea",
  "/private/tmp/xfs-100000000/r2rea",
  "/__rea_doctor_fixture__/.bun/install/cache/.bunx-1000/r2rea@1.2.3/node_modules/.bin/r2rea",
  "/__rea_doctor_fixture__/.bun/install/cache/.bunx-1000/@scope/r2rea@1.2.3/node_modules/.bin/r2rea",
  "/tmp/bunx-0-r2rea@1.2.3/node_modules/.bin/r2rea",
  "/tmp/bunx-1000-@scope/r2rea@1.2.3/node_modules/.bin/r2rea",
] as const;

const POSIX_INSTALLATIONS = [
  "/__rea_doctor_fixture__/usr/local/bin/r2rea",
  "/__rea_doctor_fixture__/opt/_npx/bin/r2rea",
  "/__rea_doctor_fixture__/opt/pnpm/dlx/bin/r2rea",
  "/__rea_doctor_fixture__/.bun/bin/r2rea",
  "/__rea_doctor_fixture__/.yarn/bin/r2rea",
  "/__rea_doctor_fixture__/src/r2rea/node_modules/.bin/r2rea",
  `/__rea_doctor_fixture__/cache/_NPX/${NPX_KEY}/node_modules/.bin/r2rea`,
  `/__rea_doctor_fixture__/cache/_npx/${NPX_KEY.toUpperCase()}/node_modules/.bin/r2rea`,
  "/__rea_doctor_fixture__/cache/_npx/af752b9a0123456/node_modules/.bin/r2rea",
  "/__rea_doctor_fixture__/cache/dlx/abcdef0123456789/pkg/node_modules/.bin/r2rea",
  "/__rea_doctor_fixture__/opt/xfs-904b1c0/dlx-74/node_modules/.bin/r2rea",
  "/__rea_doctor_fixture__/opt/tools/dlx-74/node_modules/.bin/r2rea",
  "/__rea_doctor_fixture__/opt/xfs-904b1c0/r2rea",
  "/__rea_doctor_fixture__/opt/xfs-904b1c0/bin/r2rea",
  "/__rea_doctor_fixture__/opt/xfs-deadbeef/bin/r2rea",
  "/__rea_doctor_fixture__/work/xfs-deadbeef/project/node_modules/.bin/r2rea",
  "/__rea_doctor_fixture__/work/xfs-deadbeef/dlx-tools/node_modules/.bin/r2rea",
  "/__rea_doctor_fixture__/work/xfs-deadbeef/node_modules/.bin/r2rea",
  "/__rea_doctor_fixture__/cache\\_npx\\af752b9a01234567\\node_modules\\.bin\\r2rea",
] as const;

const WINDOWS_CACHE_SHIMS = [
  `C:\\__rea_doctor_fixture__\\npm-cache\\_NPX\\${NPX_KEY.toUpperCase()}\\NODE_MODULES\\.BIN\\r2rea.cmd`,
  `C:\\__rea_doctor_fixture__\\pnpm-cache\\DLX\\${PNPM_KEY_64.toUpperCase()}\\PKG\\NODE_MODULES\\.BIN\\r2rea.cmd`,
  `C:\\__rea_doctor_fixture__\\custom\\DLX\\${PNPM_KEY_32.toUpperCase()}\\19A0BC1-1C\\NODE_MODULES\\.BIN\\r2rea.CMD`,
  "C:\\Users\\a\\AppData\\Local\\Temp\\xfs-904B1C07\\dlx-18596\\node_modules\\.bin\\r2rea.cmd",
  "C:\\Users\\a\\AppData\\Local\\Temp\\xfs-904B1C07\\r2rea.cmd",
  "C:\\Users\\a\\AppData\\Local\\Temp\\BUNX-501-r2rea@1.2.3\\NODE_MODULES\\.BIN\\r2rea.CMD",
  "C:\\Users\\a\\AppData\\Local\\Temp\\bunx-501-@Scope\\r2rea@1.2.3\\node_modules\\.bin\\r2rea.exe",
  "C:\\__rea_doctor_fixture__\\.bun\\install\\cache\\.BUNX-1000\\@scope\\r2rea@1.2.3\\node_modules\\.bin\\r2rea.exe",
] as const;

const WINDOWS_FORWARD_SLASH_SHIMS = [
  `C:/__rea_doctor_fixture__/npm-cache/_NPX/${NPX_KEY.toUpperCase()}/NODE_MODULES/.BIN/r2rea.cmd`,
  `C:/__rea_doctor_fixture__/custom-cache/dlx/${PNPM_KEY_32}/mip2flf3-5z/node_modules/.bin/r2rea.cmd`,
  "C:/Users/a/AppData/Local/Temp/xfs-904B1C07/dlx-18596/node_modules/.bin/r2rea.cmd",
  "C:/Users/a/AppData/Local/Temp/xfs-904B1C07/r2rea.cmd",
  "C:/Users/a/AppData/Local/Temp/bunx-501-r2rea@1.2.3/node_modules/.bin/r2rea.exe",
  "C:/__rea_doctor_fixture__/.bun/install/cache/.BUNX-1000/@scope/r2rea@1.2.3/node_modules/.bin/r2rea.exe",
] as const;

const WINDOWS_INSTALLATIONS = [
  "C:\\__rea_doctor_fixture__\\nodejs\\r2rea.cmd",
  "C:\\__rea_doctor_fixture__\\_npx\\bin\\r2rea.cmd",
  "C:\\__rea_doctor_fixture__\\pnpm\\dlx\\bin\\r2rea.cmd",
  "C:\\__rea_doctor_fixture__\\.bun\\bin\\r2rea.exe",
  "C:\\__rea_doctor_fixture__\\.yarn\\bin\\r2rea.cmd",
  "D:\\__rea_doctor_fixture__\\src\\r2rea\\node_modules\\.bin\\r2rea.cmd",
  "C:\\__rea_doctor_fixture__\\tools\\xfs-DEADBEEF\\bin\\r2rea.cmd",
  "C:\\__rea_doctor_fixture__\\work\\xfs-DEADBEEF\\project\\node_modules\\.bin\\r2rea.cmd",
  "C:\\__rea_doctor_fixture__\\work\\xfs-DEADBEEF\\dlx-tools\\node_modules\\.bin\\r2rea.cmd",
  "C:\\__rea_doctor_fixture__\\work\\xfs-DEADBEEF\\node_modules\\.bin\\r2rea.cmd",
] as const;

const listedLaunchers = (
  shims: readonly string[],
  installations: readonly string[],
): readonly string[] => {
  const lines: string[] = [];
  const count = Math.max(shims.length, installations.length);
  for (let index = 0; index < count; index += 1) {
    const shim = shims[index];
    const installation = installations[index];
    if (shim !== undefined) lines.push(shim);
    if (installation !== undefined) lines.push(installation);
  }
  return lines;
};

const installationsFrom = (
  platform: NodeJS.Platform,
  lines: readonly string[],
) =>
  runDoctor(
    undefined,
    systemDoctorHost({
      platform,
      environment: {
        PATH: "",
        HOME: "/__rea_doctor_fixture__/home",
        USERPROFILE: "C:\\__rea_doctor_fixture__\\home",
      },
      execFileOutput: (command, arguments_) => {
        const listed =
          platform === "win32"
            ? command === "where" && arguments_.join(" ") === "r2rea"
            : command === "which" && arguments_.join(" ") === "-a r2rea";
        return Promise.resolve(
          listed
            ? { ...silentCommand, stdout: lines.join("\n") }
            : silentCommand,
        );
      },
    }),
  );

describe("doctor installation count", () => {
  it("reports one installation when several launchers resolve to it", async () => {
    const result = await runDoctor(
      undefined,
      host({
        installationLaunchers: () =>
          Promise.resolve(
            ["r2rea", "r2rea.cmd"].map((name) => ({
              path: `C:\\npm\\${name}`,
              installation: "c:\\npm",
            })),
          ),
      }),
    );
    expect(result.identity?.installations).toEqual({
      paths: ["C:\\npm\\r2rea", "C:\\npm\\r2rea.cmd"],
      state: "single",
    });
  });

  it.each<[NodeJS.Platform, readonly string[], readonly string[]]>([
    ["linux", POSIX_CACHE_SHIMS, POSIX_INSTALLATIONS],
    ["win32", WINDOWS_CACHE_SHIMS, WINDOWS_INSTALLATIONS],
  ])(
    "on %s omits package-runner cache shims and keeps durable launchers",
    async (platform, shims, installations) => {
      const result = await installationsFrom(platform, [
        ...listedLaunchers(shims, installations),
      ]);
      expect(result.identity?.installations).toEqual({
        paths: [...installations],
        state: "multiple",
      });
    },
  );

  it.each<[NodeJS.Platform, string, readonly string[]]>([
    ["linux", POSIX_INSTALLATIONS[0], POSIX_CACHE_SHIMS],
    [
      "win32",
      WINDOWS_INSTALLATIONS[0],
      [...WINDOWS_CACHE_SHIMS, ...WINDOWS_FORWARD_SLASH_SHIMS],
    ],
  ])(
    "on %s reports one installation when cache shims share PATH",
    async (platform, installation, shims) => {
      const result = await installationsFrom(platform, [
        installation,
        ...shims,
      ]);
      expect(result.identity?.installations).toEqual({
        paths: [installation],
        state: "single",
      });
    },
  );
});
