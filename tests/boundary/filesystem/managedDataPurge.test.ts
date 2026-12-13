import { lstat, mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";

import { systemUninstallHost } from "../../../src/application/Uninstall.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

it.each(["linux", "darwin", "win32"] as const)(
  "leaves upstream and user caches alone on %s",
  async (platform) => {
    const home = await createTestTempDirectory("r2rea-purge-isolation-");
    const paths = [
      ".rea/cache",
      ".rea/state",
      ".cache/rea/kuna",
      "Library/Caches/rea/kuna",
      "custom-cache",
      ".r2rea/notes",
    ];
    for (const path of paths) {
      await mkdir(join(home, path), { recursive: true });
      await writeFile(join(home, path, "marker"), "retained");
    }
    const host = systemUninstallHost(
      home,
      undefined,
      { REA_KUNA_CACHE_DIR: join(home, "custom-cache") },
      platform,
    );
    try {
      await host.purgeData();
      for (const path of paths)
        expect(await readFile(join(home, path, "marker"), "utf8")).toBe(
          "retained",
        );
    } finally {
      await host.close?.();
    }
  },
);

it.skipIf(process.platform === "win32")(
  "protects a linked managed data root",
  async () => {
    const home = await createTestTempDirectory("r2rea-purge-symlink-");
    const external = join(home, "external");
    await mkdir(join(external, "cache"), { recursive: true });
    await writeFile(join(external, "cache", "marker"), "retained");
    await symlink(external, join(home, ".r2rea"));
    const host = systemUninstallHost(home, undefined, {}, "linux");
    try {
      expect(await host.purgeData()).toContainEqual(
        expect.objectContaining({ name: "cache", status: "retained" }),
      );
      expect(await readFile(join(external, "cache", "marker"), "utf8")).toBe(
        "retained",
      );
    } finally {
      await host.close?.();
    }
  },
);

it.each(["darwin", "linux"] as const)(
  "purges producer-owned default cache namespaces on %s and preserves their siblings",
  async (platform) => {
    const home = await createTestTempDirectory("rea-managed-cache-purge-");
    const cache = join(
      home,
      platform === "darwin" ? "Library/Caches" : "xdg-cache",
    );
    const directories = [
      join(home, ".r2rea", "cache"),
      join(home, ".r2rea", "state"),
      ...(platform === "linux"
        ? [join(cache, "r2rea", "hopper-releases")]
        : []),
    ];
    for (const directory of directories) {
      await mkdir(directory, { recursive: true });
      await writeFile(join(directory, "cached"), "REA cache");
    }
    const sibling = join(cache, "r2rea", "caller-evidence");
    await mkdir(sibling, { recursive: true });
    await writeFile(join(sibling, "retained"), "caller evidence");
    const host = systemUninstallHost(
      home,
      undefined,
      { XDG_CACHE_HOME: cache },
      platform,
    );
    try {
      const result = await host.purgeData();
      expect(result.filter(({ status }) => status === "removed")).toHaveLength(
        directories.length,
      );
      for (const directory of directories)
        await expect(readFile(join(directory, "cached"))).rejects.toMatchObject(
          { code: "ENOENT" },
        );
      expect(await readFile(join(sibling, "retained"), "utf8")).toBe(
        "caller evidence",
      );
      expect(
        (await host.purgeData()).every(({ status }) => status === "skipped"),
      ).toBe(true);
    } finally {
      await host.close?.();
    }
  },
);

it("purges the Darwin ownership-helper cache", async () => {
  const home = await createTestTempDirectory("rea-managed-helper-cache-");
  const helper = join(home, "Library/Caches/r2rea/process-helper");
  await mkdir(join(helper, "a".repeat(64)), { recursive: true });
  await writeFile(join(helper, "a".repeat(64), "reader"), "REA helper");
  const host = systemUninstallHost(home, undefined, {}, "darwin");
  try {
    expect(await host.purgeData()).toContainEqual(
      expect.objectContaining({ name: "process-helper", status: "removed" }),
    );
    await expect(lstat(helper)).rejects.toMatchObject({ code: "ENOENT" });
  } finally {
    await host.close?.();
  }
});

it("reports the Hopper producer's invalid cache selection rather than silently falling back", async () => {
  const home = await createTestTempDirectory("rea-managed-cache-invalid-");
  const fallback = join(home, ".cache", "r2rea", "hopper-releases");
  await mkdir(fallback, { recursive: true });
  await writeFile(join(fallback, "release"), "retained");
  const host = systemUninstallHost(
    home,
    undefined,
    { XDG_CACHE_HOME: "relative" },
    "linux",
  );
  try {
    expect(await host.purgeData()).toContainEqual(
      expect.objectContaining({
        name: "hopper-releases",
        status: "failed",
        detail: expect.stringContaining("absolute"),
      }),
    );
    expect(await readFile(join(fallback, "release"), "utf8")).toBe("retained");
  } finally {
    await host.close?.();
  }
});
