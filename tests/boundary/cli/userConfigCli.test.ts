import { lstat, mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { expect } from "vitest";

import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { cliTest } from "../../support/cli/cliFixture.js";
import { registrationEnvironment } from "../../support/cli/registrationEnvironment.js";

cliTest(
  "persists the radiff2 path and reports configuration origins",
  async ({ cli }) => {
    const home = await createTestTempDirectory("rea-radiff2-config-");
    const xdg = join(home, ".config");
    const saved = join(home, "radiff2", "bin");
    const override = join(home, "override", "bin");
    const run = (args: readonly string[], radiff2?: string) =>
      cli.run({
        arguments: [...args, "--json"],
        cwd: home,
        environment: {
          HOME: home,
          USERPROFILE: home,
          XDG_CONFIG_HOME: xdg,
          REA_RADIFF2_COMMAND: radiff2,
        },
        freshProcess: true,
      });

    const setting = "REA_RADIFF2_COMMAND";
    const set = await run(["config", "--set", `${setting}=${saved}`]);
    expect(set.exitCode, set.stdout + set.stderr).toBe(0);
    const config = join(xdg, "r2rea", "r2rea.json");
    expect(JSON.parse(await readFile(config, "utf8"))).toMatchObject({
      [setting]: saved,
    });

    const invalid = await run(["config", "--set", `${setting}=relative/bin`]);
    expect(invalid.exitCode).toBe(1);
    expect(invalid.json).toMatchObject({
      code: "configuration_invalid",
      details: {
        settings: [
          { setting, constraint: expect.stringContaining("absolute") },
        ],
      },
    });
    for (const [radiff2, value, source] of [
      [undefined, saved, "config"],
      [override, override, "env"],
    ] as const) {
      expect(
        (await run(["config", "--get", setting], radiff2)).json,
      ).toMatchObject({
        setting,
        value,
        source,
      });
    }
  },
);

cliTest(
  "reports persisted setting origins and keeps startup recovery actionable",
  async ({ cli }) => {
    const home = await createTestTempDirectory("rea-user-config-cli-");
    const xdg = join(home, ".config");
    const config = join(xdg, "r2rea", "r2rea.json");
    const saved = join(home, "radare2-saved");
    const override = join(home, "radare2-env");
    const environment = {
      HOME: home,
      USERPROFILE: home,
      XDG_CONFIG_HOME: xdg,
      REA_R2_COMMAND: undefined,
    };
    const run = (
      arguments_: readonly string[],
      env = environment as NodeJS.ProcessEnv,
    ) =>
      cli.run({
        arguments: arguments_,
        cwd: home,
        environment: env,
        freshProcess: true,
      });

    const set = await run([
      "config",
      "--set",
      `REA_R2_COMMAND=${saved}`,
      "--json",
    ]);
    expect(set.exitCode, [set.stdout, set.stderr].join("\n")).toBe(0);
    const get = ["config", "--get", "REA_R2_COMMAND", "--json"];
    expect((await run(get)).json).toMatchObject({
      value: saved,
      source: "config",
    });
    expect(
      (await run(get, { ...environment, REA_R2_COMMAND: override })).json,
    ).toMatchObject({
      value: override,
      source: "env",
    });

    const emptyOverride = { ...environment, REA_R2_COMMAND: "" };
    const effective = { value: "", source: "env" };
    expect.soft((await run(get, emptyOverride)).json).toMatchObject(effective);
    expect
      .soft((await run(["config", "--json"], emptyOverride)).json)
      .toMatchObject({ settings: { REA_R2_COMMAND: effective } });
    await mkdir(dirname(config), { recursive: true });
    await writeFile(config, "{ broken");
    const version = await run(["--version", "--json"]);
    expect(version.exitCode, version.stderr).toBe(0);
    const doctor = await run(["doctor", "--json"]);
    expect(doctor.exitCode).toBe(1);
    expect(doctor.json).toMatchObject({
      ok: false,
      error: {
        code: "CONFIGURATION_INVALID",
        message: expect.stringContaining("must be valid JSON"),
      },
    });
    const mcp = await run(["mcp"]);
    expect(mcp.exitCode).toBe(1);
    expect(mcp.stderr).toContain(config);
    expect(mcp.stderr).toContain("must be valid JSON");
    expect(await readFile(config, "utf8")).toBe("{ broken");
  },
);

for (const purgeData of [false, true]) {
  cliTest(
    `uninstall with purge-data=${String(purgeData)} cleans owned resources when saved provider settings are malformed`,
    async ({ cli }) => {
      const home = await createTestTempDirectory(
        "rea-uninstall-provider-config-",
      );
      const environment = await registrationEnvironment(home);
      const config = join(environment.XDG_CONFIG_HOME!, "r2rea", "r2rea.json");
      const registration = join(home, ".claude.json");
      const cache = join(home, ".r2rea", "cache", "sentinel");
      const malformed = "{ broken";
      const cacheContents = "owned cache";
      const peer = { command: "other-server" };
      await mkdir(dirname(config), { recursive: true });
      await mkdir(dirname(cache), { recursive: true });
      await writeFile(config, malformed);
      await writeFile(cache, cacheContents);
      await writeFile(
        registration,
        JSON.stringify({
          mcpServers: {
            r2rea: { command: "npx", args: ["-y", "r2rea@1.0.0", "mcp"] },
            peer,
          },
        }),
      );
      const result = await cli.run({
        arguments: [
          "uninstall",
          ...(purgeData ? ["--purge-data"] : []),
          "--json",
        ],
        cwd: home,
        environment,
        freshProcess: true,
      });
      expect(result.exitCode, result.stdout).toBe(0);
      expect(result.json).toMatchObject({
        status: "complete",
        items: expect.arrayContaining([
          expect.objectContaining({ name: "claude_code", status: "removed" }),
        ]),
      });
      expect(JSON.parse(await readFile(registration, "utf8"))).toEqual({
        mcpServers: { peer },
      });
      expect(await readFile(config, "utf8")).toBe(malformed);
      if (purgeData)
        await expect(lstat(cache)).rejects.toMatchObject({ code: "ENOENT" });
      else expect(await readFile(cache, "utf8")).toBe(cacheContents);
    },
  );
}

cliTest(
  "setup leaves shared defaults live and preserves client overrides",
  async ({ cli }) => {
    const home = await createTestTempDirectory("rea-user-config-setup-");
    const config = join(home, ".cursor", "mcp.json");
    const firstDefault = join(home, "first-radiff2");
    const secondDefault = join(home, "second-radiff2");
    const clientOverride = join(home, "cursor-radiff2");
    const environment: NodeJS.ProcessEnv = {
      HOME: home,
      USERPROFILE: home,
      XDG_CONFIG_HOME: join(home, "xdg"),
      CURSOR_CONFIG_DIR: undefined,
      REA_RADIFF2_COMMAND: undefined,
    };
    const run = (arguments_: readonly string[], env = environment) =>
      cli.run({
        arguments: arguments_,
        cwd: home,
        environment: env,
        freshProcess: true,
      });
    const save = async (path: string) => {
      const result = await run([
        "config",
        "--set",
        `REA_RADIFF2_COMMAND=${path}`,
        "--json",
      ]);
      expect(result.exitCode, result.stderr).toBe(0);
    };
    const setup = async (env = environment) => {
      const result = await run(
        ["setup", "--client", "cursor", "--skill=false", "--yes", "--json"],
        env,
      );
      expect(result.json, result.stderr).toMatchObject({ status: "ready" });
      return JSON.parse(await readFile(config, "utf8"));
    };

    await save(firstDefault);
    const initial = await setup();
    expect(initial.mcpServers.r2rea.env ?? {}).not.toHaveProperty(
      "REA_RADIFF2_COMMAND",
    );

    await save(secondDefault);
    expect(
      (await run(["config", "--get", "REA_RADIFF2_COMMAND", "--json"])).json,
    ).toMatchObject({ value: secondDefault, source: "config" });
    expect((await setup()).mcpServers.r2rea.env ?? {}).not.toHaveProperty(
      "REA_RADIFF2_COMMAND",
    );

    expect(
      (await setup({ ...environment, REA_RADIFF2_COMMAND: clientOverride }))
        .mcpServers.r2rea.env,
    ).toMatchObject({ REA_RADIFF2_COMMAND: clientOverride });
    expect((await setup()).mcpServers.r2rea.env).toMatchObject({
      REA_RADIFF2_COMMAND: clientOverride,
    });
  },
);

cliTest.skipIf(process.platform === "win32")(
  "refuses a saved configuration FIFO during reads and edits without waiting for a writer",
  async ({ cli, processes }) => {
    const home = await createTestTempDirectory("rea-user-config-fifo-");
    const xdg = join(home, "xdg");
    const config = join(xdg, "r2rea", "r2rea.json");
    await mkdir(dirname(config), { recursive: true });
    const created = await processes.run("mkfifo", [config], {
      timeoutMs: 5_000,
    });
    expect(created.exitCode, created.stderr).toBe(0);
    for (const arguments_ of [
      ["doctor", "--json"],
      ["mcp"],
      ["config", "--set", `REA_R2_COMMAND=${join(home, "radare2")}`, "--json"],
    ]) {
      const result = await cli.run({
        arguments: arguments_,
        cwd: home,
        environment: { HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: xdg },
        freshProcess: true,
        timeoutMs: 5_000,
      });
      expect(result.exitCode, JSON.stringify(arguments_)).toBe(1);
      const diagnostic = [result.stdout, result.stderr].join("\n");
      expect(diagnostic).toContain(config);
      expect(diagnostic).toContain("regular JSON file");
    }
    expect((await lstat(config)).isFIFO()).toBe(true);
    expect(await readdir(dirname(config))).toEqual(["r2rea.json"]);
  },
);

// Linux verifies a launcher against authenticated publisher metadata. The macOS
// fixture can exercise selection with a local executable and no publisher access.
