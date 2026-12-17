import { basename, dirname, join } from "node:path";
import { writeFile } from "node:fs/promises";
import { expect, it } from "vitest";
import { parseConfig } from "../../../src/config/parseConfig.js";
import { Radare2Provider } from "../../../src/radare2/Radare2Provider.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

it("reports the selected executable and its capabilities from the same lookup without launching it", async () => {
  const config = parseConfig({});
  if (!config.ok) throw config.error;
  const root = await createTestTempDirectory("rea-radare2-lookup-");
  const missing = join(root, "missing");
  const denied = join(root, "nonexecutable");
  await writeFile(denied, "", { mode: 0o600 });
  for (const [command, path, available] of [
    [missing, root, false],
    ["missing", root, false],
    [root, root, false],
    [process.execPath, root, true],
    [basename(process.execPath), dirname(process.execPath), true],
    ...(process.platform === "win32" ? [] : [[denied, root, false] as const]),
  ] as const) {
    const provider = new Radare2Provider(
      { REA_R2_COMMAND: command, PATH: path },
      config.value,
    );
    const snapshot = await provider.inspectReadinessSnapshot();
    expect(snapshot.availability.status, command).toBe(
      available ? "available" : "unavailable",
    );
    expect(snapshot.capabilities.length).toBeGreaterThan(0);
    for (const capability of snapshot.capabilities)
      expect(capability.available, command).toBe(available);
    if (available)
      expect(snapshot.availability.diagnostics).toMatchObject({
        command,
        version_probed: false,
      });
  }
});
