import {
  mkdir,
  readdir,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, posix, win32 } from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import {
  applyUserConfigurationDefaults,
  parseUserConfig,
} from "../../src/config/userConfig.js";
import { userConfigFilePath } from "../../src/application/UserConfigurationLocation.js";
import {
  loadUserConfiguration,
  loadUserConfigurationDefaults,
  updateUserConfig,
} from "../../src/application/UserConfigurationStore.js";

const roots: string[] = [];

afterEach(async () => {
  await Promise.all(
    roots.splice(0).map((path) => rm(path, { recursive: true, force: true })),
  );
});

describe("userConfigFilePath", () => {
  it("prefers XDG_CONFIG_HOME when set to an absolute path", () => {
    const path = userConfigFilePath(
      { XDG_CONFIG_HOME: "/custom/xdg" },
      "darwin",
    );
    expect(path).toBe("/custom/xdg/r2rea/r2rea.json");
  });

  it("falls back to ~/.config when XDG_CONFIG_HOME is relative or empty", () => {
    const home = "/home/custom";
    expect(
      userConfigFilePath({ HOME: home, XDG_CONFIG_HOME: "relative" }, "linux"),
    ).toBe(posix.join(home, ".config", "r2rea", "r2rea.json"));
    expect(
      userConfigFilePath({ HOME: home, XDG_CONFIG_HOME: "" }, "linux"),
    ).toBe(posix.join(home, ".config", "r2rea", "r2rea.json"));
  });

  it("resolves under USERPROFILE on Windows", () => {
    const home = "C:\\Users\\custom";
    expect(userConfigFilePath({ USERPROFILE: home }, "win32")).toBe(
      win32.join(home, ".config", "r2rea", "r2rea.json"),
    );
  });
});

describe("parseUserConfig", () => {
  it("accepts known provider settings with string values", () => {
    const parsed = parseUserConfig({
      REA_R2_COMMAND: "/opt/bin/radare2",
      REA_RADIFF2_COMMAND: "/usr/bin/radiff2",
    });
    expect(parsed).toEqual({
      ok: true,
      value: {
        REA_R2_COMMAND: "/opt/bin/radare2",
        REA_RADIFF2_COMMAND: "/usr/bin/radiff2",
      },
    });
  });

  it("rejects unknown keys so a typo'd edit fails loudly", () => {
    const parsed = parseUserConfig({ REA_R2_COMAND: "/opt/bin/radare2" });
    expect(parsed.ok).toBe(false);
  });

  it.each(["REA_R2_COMMAND", "REA_RADIFF2_COMMAND"])(
    "requires an absolute saved path for %s",
    (key) => {
      expect(parseUserConfig({ [key]: "bin/executable" })).toMatchObject({
        ok: false,
        error: { settings: [{ setting: key, constraint: "must be absolute" }] },
      });
    },
  );
  it("rejects invalid executable paths before they can reach process creation", () => {
    expect(parseUserConfig({ REA_R2_COMMAND: "/bin/r2\0x" }).ok).toBe(false);
  });

  it("rejects non-string values", () => {
    const parsed = parseUserConfig({ REA_R2_COMMAND: 42 });
    expect(parsed.ok).toBe(false);
  });

  it("rejects empty-string values so a saved empty setting cannot block startup", () => {
    const parsed = parseUserConfig({ REA_R2_COMMAND: "" });
    expect(parsed.ok).toBe(false);
  });

  it("rejects non-object documents", () => {
    expect(parseUserConfig(["not", "an object"]).ok).toBe(false);
    expect(parseUserConfig(null).ok).toBe(false);
    expect(parseUserConfig("string").ok).toBe(false);
  });
});

describe("applyUserConfigurationDefaults", () => {
  it("keeps explicit values and records only the defaults that filled a gap", () => {
    const environment = {
      HOME: "/home/user",
      REA_RADIFF2_COMMAND: "/from-env",
    };
    const merged = applyUserConfigurationDefaults(environment, {
      REA_R2_COMMAND: "/from-config",
      REA_RADIFF2_COMMAND: "/from-config",
    });
    expect(merged.environment).toEqual({
      ...environment,
      REA_R2_COMMAND: "/from-config",
    });
    expect([...merged.savedDefaults]).toEqual(["REA_R2_COMMAND"]);
    expect(Object.isFrozen(merged.environment)).toBe(true);
  });
});

describe("loadUserConfigurationDefaults", () => {
  it("loads validated defaults from the selected config file", async () => {
    const root = tempHome();
    const path = userConfigFilePath({ HOME: root }, "darwin");
    await mkdir(join(root, ".config", "r2rea"), { recursive: true });
    await writeFile(
      path,
      JSON.stringify({ REA_R2_COMMAND: "/opt/bin/radare2" }),
    );
    expect(
      await loadUserConfigurationDefaults({ HOME: root }, "darwin"),
    ).toEqual({
      ok: true,
      value: { REA_R2_COMMAND: "/opt/bin/radare2" },
    });
  });

  it("loads no defaults when the file is missing", async () => {
    expect(
      await loadUserConfigurationDefaults({ HOME: tempHome() }, "darwin"),
    ).toEqual({
      ok: true,
      value: {},
    });
  });

  it.skipIf(process.platform === "win32")(
    "follows a regular config symlink for startup and refuses to edit the link",
    async () => {
      const root = tempHome();
      const path = userConfigFilePath({ HOME: root }, "darwin");
      const target = join(root, "selected.json");
      const text = '{ "REA_RADIFF2_COMMAND": "/linked" }\n';
      await mkdir(join(root, ".config", "r2rea"), { recursive: true });
      await writeFile(target, text);
      await symlink(target, path);
      expect(
        await loadUserConfigurationDefaults({ HOME: root }, "darwin"),
      ).toEqual({
        ok: true,
        value: { REA_RADIFF2_COMMAND: "/linked" },
      });
      await expect(
        updateUserConfig(
          { HOME: root },
          { REA_RADIFF2_COMMAND: "/other" },
          [],
          "darwin",
        ),
      ).rejects.toThrow("regular JSON file");
      expect(await readFile(target, "utf8")).toBe(text);
      expect(await readdir(join(root, ".config", "r2rea"))).toEqual([
        "r2rea.json",
      ]);
    },
  );
});

it.skipIf(process.platform === "win32")(
  "edits and backs up the config selected through native symlink and parent traversal",
  async () => {
    const home = tempHome();
    const lexical = join(home, "lexical");
    const physical = join(home, "physical");
    await mkdir(join(lexical, "r2rea"), { recursive: true });
    await mkdir(join(physical, "child"), { recursive: true });
    await mkdir(join(physical, "r2rea"), { recursive: true });
    await symlink(join(physical, "child"), join(lexical, "alias"));
    const selectedConfigHome = `${lexical}/alias/..`;
    const selected = join(physical, "r2rea", "r2rea.json");
    const decoy = join(lexical, "r2rea", "r2rea.json");
    const selectedBytes = '{ "REA_RADIFF2_COMMAND": "/selected-radiff2" }\n';
    const decoyBytes = '{ "REA_RADIFF2_COMMAND": "/decoy-radiff2" }\n';
    await writeFile(selected, selectedBytes);
    await writeFile(decoy, decoyBytes);

    const environment = { HOME: home, XDG_CONFIG_HOME: selectedConfigHome };
    expect(await loadUserConfigurationDefaults(environment)).toEqual({
      ok: true,
      value: { REA_RADIFF2_COMMAND: "/selected-radiff2" },
    });
    await updateUserConfig(
      environment,
      { REA_RADIFF2_COMMAND: "/updated-radiff2" },
      [],
    );
    expect(JSON.parse(await readFile(selected, "utf8"))).toEqual({
      REA_RADIFF2_COMMAND: "/updated-radiff2",
    });
    expect(await readFile(`${selected}.rea.backup`, "utf8")).toBe(
      selectedBytes,
    );
    expect(await readFile(decoy, "utf8")).toBe(decoyBytes);
    expect(await readdir(join(lexical, "r2rea"))).toEqual(["r2rea.json"]);
    expect((await readdir(join(physical, "r2rea"))).sort()).toEqual([
      "r2rea.json",
      "r2rea.json.rea.backup",
    ]);
  },
);

it
  .skipIf(process.platform === "win32")
  .for(["default", "native-parent"] as const)(
  "creates the first saved config through a parent directory alias (%s)",
  async (layout) => {
    const home = tempHome();
    const physical = join(home, "physical");
    const lexical = join(home, "lexical");
    const nested = layout === "native-parent";
    const link = nested ? join(lexical, "alias") : join(home, ".config");
    const target = nested ? join(physical, "child") : physical;
    await mkdir(target, { recursive: true });
    await mkdir(lexical);
    await symlink(target, link);
    const environment: NodeJS.ProcessEnv = nested
      ? { HOME: home, XDG_CONFIG_HOME: `${link}/..` }
      : { HOME: home };
    const settings = { REA_RADIFF2_COMMAND: "/initial-radiff2" };
    const selectedDirectory = join(physical, "r2rea");

    await expect(
      readFile(join(selectedDirectory, "r2rea.json")),
    ).rejects.toMatchObject({
      code: "ENOENT",
    });
    expect(await updateUserConfig(environment, settings, [])).toEqual({
      settings,
      removed: [],
    });
    expect(
      JSON.parse(await readFile(join(selectedDirectory, "r2rea.json"), "utf8")),
    ).toEqual(settings);
    expect(await readdir(selectedDirectory)).toEqual(["r2rea.json"]);
    expect(await readdir(lexical)).toEqual(nested ? ["alias"] : []);
  },
);

describe("updateUserConfig", () => {
  it("creates the config file with sorted settings and a trailing newline", async () => {
    const root = tempHome();
    const saved = await updateUserConfig(
      { HOME: root },
      {
        REA_RADIFF2_COMMAND: "/usr/bin/radiff2",
        REA_R2_COMMAND: "/opt/bin/radare2",
      },
      [],
      "darwin",
    );
    expect(saved.settings).toEqual({
      REA_R2_COMMAND: "/opt/bin/radare2",
      REA_RADIFF2_COMMAND: "/usr/bin/radiff2",
    });
    const onDisk = await readFile(
      join(root, ".config", "r2rea", "r2rea.json"),
      "utf8",
    );
    expect(onDisk).toBe(
      '{\n  "REA_R2_COMMAND": "/opt/bin/radare2",\n  "REA_RADIFF2_COMMAND": "/usr/bin/radiff2"\n}\n',
    );
  });

  it("merges into an existing config without dropping other keys", async () => {
    const root = tempHome();
    await updateUserConfig(
      { HOME: root },
      { REA_R2_COMMAND: "/opt/bin/radare2" },
      [],
      "darwin",
    );
    const saved = await updateUserConfig(
      { HOME: root },
      { REA_RADIFF2_COMMAND: "/usr/bin/radiff2" },
      [],
      "darwin",
    );
    expect(saved.settings).toEqual({
      REA_R2_COMMAND: "/opt/bin/radare2",
      REA_RADIFF2_COMMAND: "/usr/bin/radiff2",
    });
  });

  it("unset removes only the named keys and reports what was removed", async () => {
    const root = tempHome();
    await updateUserConfig(
      { HOME: root },
      {
        REA_R2_COMMAND: "/opt/bin/radare2",
        REA_RADIFF2_COMMAND: "/usr/bin/radiff2",
      },
      [],
      "darwin",
    );
    const { removed } = await updateUserConfig(
      { HOME: root },
      {},
      ["REA_R2_COMMAND"],
      "darwin",
    );
    expect(removed).toEqual(["REA_R2_COMMAND"]);
    const onDisk = JSON.parse(
      await readFile(join(root, ".config", "r2rea", "r2rea.json"), "utf8"),
    );
    expect(onDisk).toEqual({ REA_RADIFF2_COMMAND: "/usr/bin/radiff2" });
  });

  it("unset on a missing file is a no-op", async () => {
    const { removed } = await updateUserConfig(
      { HOME: tempHome() },
      {},
      ["REA_RADIFF2_COMMAND"],
      "darwin",
    );
    expect(removed).toEqual([]);
  });

  it("keeps the exact first snapshot and leaves no lock or staging entries", async () => {
    const root = tempHome();
    const path = userConfigFilePath({ HOME: root }, "darwin");
    const configDir = join(root, ".config", "r2rea");
    const original = Buffer.from(
      '{ \t"REA_R2_COMMAND": "/opt/bin/radare2" }\r\n',
    );
    await mkdir(configDir, { recursive: true });
    await writeFile(path, original);
    await updateUserConfig({ HOME: root }, {}, ["REA_R2_COMMAND"], "darwin");
    await updateUserConfig(
      { HOME: root },
      { REA_RADIFF2_COMMAND: "/other" },
      [],
      "darwin",
    );
    expect((await readdir(configDir)).sort()).toEqual([
      "r2rea.json",
      "r2rea.json.rea.backup",
    ]);
    expect((await readFile(`${path}.rea.backup`)).equals(original)).toBe(true);
    expect(JSON.parse(await readFile(path, "utf8"))).toEqual({
      REA_RADIFF2_COMMAND: "/other",
    });
  });
  it("rejects a native-invalid value and a second writer without changing the current file", async () => {
    const root = tempHome();
    const environment = { HOME: root };
    const path = userConfigFilePath(environment, "darwin");
    await updateUserConfig(
      environment,
      { REA_RADIFF2_COMMAND: "/original" },
      [],
      "darwin",
    );
    const original = await readFile(path, "utf8");
    await expect(
      updateUserConfig(
        environment,
        { REA_RADIFF2_COMMAND: "relative" },
        [],
        "darwin",
      ),
    ).rejects.toMatchObject({ _tag: "ConfigurationError" });
    await mkdir(`${path}.lock`);
    await expect(
      updateUserConfig(
        environment,
        { REA_RADIFF2_COMMAND: "/other" },
        [],
        "darwin",
      ),
    ).rejects.toMatchObject({ _tag: "ConfigurationError" });
    expect(await readFile(path, "utf8")).toBe(original);
    await expect(readFile(`${path}.rea.backup`, "utf8")).rejects.toMatchObject({
      code: "ENOENT",
    });
  });
});

describe("loadUserConfiguration", () => {
  it("reports an unreadable config file as a configuration error, not a crash", async () => {
    const root = tempHome();
    await mkdir(join(root, ".config", "r2rea", "r2rea.json"), {
      recursive: true,
    });
    const result = await loadUserConfiguration({ HOME: root });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.message).toContain("r2rea.json");
      expect(result.error.message).toContain("could not be read");
    }
  });
});

function tempHome(): string {
  const path = mkdtempSync(join(tmpdir(), "rea-user-config-"));
  roots.push(path);
  return path;
}
