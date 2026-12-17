import { expect, it } from "vitest";

import { typedScriptFailures } from "../../../scripts/verify/typed-script-declarations-guard.mjs";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { writeFixtureFiles } from "../../support/workspace/writeFixtureFiles.js";

it.each([
  ["scripts/lib/example.mjs", "scripts/lib/example.d.mts"],
  ["scripts/lib/example.mjs", "scripts/lib/example.d.ts"],
  ["scripts/lib/example.js", "scripts/lib/example.d.ts"],
])("rejects %s when sibling %s exists", async (scriptPath, declarationPath) => {
  const root = await createTestTempDirectory("rea-typed-script-guard-");
  await writeFixtureFiles(root, {
    "tsconfig.scripts.json": JSON.stringify({ files: [scriptPath] }),
    [scriptPath]: "// @ts-check\nexport const value = 1;\n",
    [declarationPath]: "export declare const value: number;\n",
  });

  await expect(typedScriptFailures(root)).resolves.toEqual([
    expect.stringContaining(declarationPath),
  ]);
});

it.each([
  ["// @ts-check\n", 0],
  ["#!/usr/bin/env node\n// @ts-check\n", 0],
  ["", 1],
])("checks a script beginning with %j", async (prefix, count) => {
  const root = await createTestTempDirectory("rea-typed-script-guard-");
  const scriptPath = "scripts/lib/example.mjs";
  await writeFixtureFiles(root, {
    "tsconfig.scripts.json": JSON.stringify({ files: [scriptPath] }),
    [scriptPath]: prefix + "export const value = 1;\n",
  });
  await expect(typedScriptFailures(root)).resolves.toHaveLength(count);
});

it("keeps local JavaScript imports in the checked script set", async () => {
  const root = await createTestTempDirectory("rea-typed-script-guard-");
  await writeFixtureFiles(root, {
    "tsconfig.scripts.json": JSON.stringify({ files: ["scripts/main.mjs"] }),
    "scripts/main.mjs": '// @ts-check\nimport "./helper.mjs";\n',
    "scripts/helper.mjs": "export const value = 1;\n",
  });
  await expect(typedScriptFailures(root)).resolves.toEqual([
    expect.stringContaining("scripts/helper.mjs"),
  ]);
});
