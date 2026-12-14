import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";
import { createCli } from "../../../src/cli.js";
import { parseConfig } from "../../../src/config/parseConfig.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

it("setup keeps the initial target local and updates only selected Cursor settings", async () => {
  const home = await createTestTempDirectory("rea-setup-loader-environment-");
  const path = join(home, ".cursor/mcp.json");
  await mkdir(join(home, ".cursor"));
  await writeFile(path, '{"caller":"retain"}\n');
  const environment = {
    HOME: home,
    USERPROFILE: home,
    PATH: process.env.PATH ?? "",
    REA_LOG_LEVEL: "warn",
    REA_TARGET_PATH: join(home, "per-target"),
    CALLER_UNRELATED_SETTING: "do not persist",
  };
  const setup = async () => {
    let stdout = "";
    await createCli(environment).serve(
      ["setup", "--client", "cursor", "--skill=false", "--yes", "--json"],
      {
        env: environment,
        stdout: (chunk) => {
          stdout += chunk;
        },
        exit: () => undefined,
      },
    );
    return JSON.parse(stdout) as unknown;
  };
  const levelFromSavedRegistration = async () => {
    const document = JSON.parse(await readFile(path, "utf8"));
    expect(document.caller).toBe("retain");
    const saved = document.mcpServers.r2rea.env;
    expect(saved).not.toHaveProperty("CALLER_UNRELATED_SETTING");
    expect(saved).not.toHaveProperty("REA_TARGET_PATH");
    const config = parseConfig(saved);
    if (!config.ok) throw config.error;
    return config.value.logLevel;
  };

  expect(await setup()).toMatchObject({ status: "ready" });
  expect(await levelFromSavedRegistration()).toBe("warn");
  environment.REA_LOG_LEVEL = "debug";
  expect(await setup()).toMatchObject({ status: "ready" });
  expect(await levelFromSavedRegistration()).toBe("debug");
  const updated = await readFile(path, "utf8");
  environment.REA_LOG_LEVEL = "unknown";
  expect(await setup()).toMatchObject({
    status: "needs_human",
    plannedActions: [],
    appliedActions: [],
  });
  expect(await readFile(path, "utf8")).toBe(updated);
});
