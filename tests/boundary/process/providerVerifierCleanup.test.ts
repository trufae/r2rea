import {
  copyFile,
  mkdir,
  readFile,
  readdir,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";

import { expect } from "vitest";

import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { processTest } from "../../support/process/processFixture.js";

type Provider = "frida";
type Primary = "undefined" | "null" | "success";

const cases = (["frida"] as const).flatMap((provider) =>
  [
    { primary: "undefined", closeFails: false },
    { primary: "null", closeFails: false },
    { primary: "undefined", closeFails: true },
    { primary: "success", closeFails: true },
  ].map(({ primary, closeFails }) => ({
    provider,
    primary: primary as Primary,
    closeFails,
  })),
);

/** Copy the actual script; substitute only the engine-facing module boundary. */
const verifierFixture = async (provider: Provider) => {
  const root = await createTestTempDirectory("rea-provider-verifier-cleanup-");
  const temporary = join(root, "temporary");
  await mkdir(temporary);
  await mkdir(join(root, "scripts", "lib"), { recursive: true });
  await mkdir(join(root, "dist", "application", provider), { recursive: true });
  await writeFile(join(root, "package.json"), '{"type":"module"}\n');
  const script = join(root, "scripts", `verify-${provider}.mjs`);
  await copyFile(
    new URL(`../../../scripts/verify-${provider}.mjs`, import.meta.url),
    script,
  );
  // The verifier's real script-library imports, transitively.
  for (const library of [
    "verifier-cleanup.mjs",
    "verifier-fixture.mjs",
    "canonical-temporary-directory.mjs",
    "verifier-source-loader.mjs",
  ])
    await copyFile(
      new URL(`../../../scripts/lib/${library}`, import.meta.url),
      join(root, "scripts", "lib", library),
    );
  const closeBody = `
    await appendFile(process.env.REA_TEST_VERIFIER_CLOSE_LOG, "${provider}\\n");
    if (process.env.REA_TEST_VERIFIER_CLOSE_FAIL === "1")
      throw new Error("controlled ${provider} cleanup denial");
  `;
  const primaryBody = `
    if (process.env.REA_TEST_VERIFIER_PRIMARY === "undefined") throw undefined;
    if (process.env.REA_TEST_VERIFIER_PRIMARY === "null") throw null;
  `;

  await mkdir(join(root, "dist", "frida"));
  await mkdir(join(root, "dist", "domain"));
  await writeFile(
    join(root, "dist", "frida", "FridaInstrumentationManager.js"),
    `import { appendFile } from "node:fs/promises";
export class FridaInstrumentationManager {
  async closeAll() { ${closeBody} }
}
`,
  );
  await writeFile(
    join(
      root,
      "dist",
      "application",
      "frida",
      "FridaInstrumentationService.js",
    ),
    `export class FridaInstrumentationService {
  async instrument() {
    ${primaryBody}
    return { ok: true, value: {
      cleanupError: null,
      evidence: { normalized_result: {
        pid: 77,
        messages: [{ type: "send", payload: { rea_frida_verification: "ok", pid: 77 } }],
      } },
    } };
  }
}
`,
  );
  await copyFile(
    new URL("../../../dist/domain/fridaRemoteAddress.js", import.meta.url),
    join(root, "dist", "domain", "fridaRemoteAddress.js"),
  );

  return { root, script, temporary, closeLog: join(root, "close.log") };
};

// These are simulated provider outcomes exercising real verifier orchestration;
// they establish no Frida instrumentation behavior.
processTest.for(cases)(
  "$provider verifier preserves primary=$primary with closeFails=$closeFails",
  async ({ provider, primary, closeFails }, { processes }) => {
    const fixture = await verifierFixture(provider);
    const result = await processes.run(process.execPath, [fixture.script], {
      cwd: fixture.root,
      env: {
        ...process.env,
        TMPDIR: fixture.temporary,
        TEMP: fixture.temporary,
        TMP: fixture.temporary,
        REA_TEST_VERIFIER_PRIMARY: primary,
        REA_TEST_VERIFIER_CLOSE_FAIL: closeFails ? "1" : "0",
        REA_TEST_VERIFIER_CLOSE_LOG: fixture.closeLog,
      },
    });

    expect(result.signal, result.stderr).toBeNull();
    expect(result.exitCode, result.stderr).toBe(1);
    const reasons = [
      ...(primary === "success" ? [] : [primary]),
      ...(closeFails ? [`controlled ${provider} cleanup denial`] : []),
    ];
    const retained = await readdir(fixture.temporary);
    expect(retained).toEqual([]);
    expect(result.stderr).toBe(
      `Frida real-provider verification failed: ${reasons.join("; ")}\n`,
    );
    expect(result.stdout).toBe("");
    expect(await readFile(fixture.closeLog, "utf8")).toBe(`${provider}\n`);
  },
);
