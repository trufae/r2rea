import { execFile, execFileSync } from "node:child_process";
import { copyFile, mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

import { describe, expect, it } from "vitest";
import { z } from "zod";

import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const runNode = (source: string, ...arguments_: string[]): string =>
  execFileSync(
    process.execPath,
    ["--input-type=module", "-e", source, ...arguments_],
    { cwd: root, encoding: "utf8" },
  );

describe("reverse-tools mutation configuration", () => {
  it("loads the active targets and report destinations from the Stryker configuration", () => {
    const result = runNode(
      `const { default: config } = await import(process.argv[1]);
       process.stdout.write(JSON.stringify({
         targets: config.mutate.length,
         json: config.jsonReporter?.fileName,
         html: config.htmlReporter?.fileName,
         dryRunOnly: config.dryRunOnly ?? false,
         reporters: config.reporters,
       }));`,
      pathToFileURL(join(root, "stryker.config.mjs")).href,
    );
    const config = z
      .object({
        targets: z.number().int().positive(),
        json: z.literal("reports/mutation/reverse-tools.json"),
        html: z.literal("reports/mutation/reverse-tools.html"),
        dryRunOnly: z.literal(false),
        reporters: z.array(z.string()),
      })
      .parse(JSON.parse(result));
    expect(config.reporters).toEqual(expect.arrayContaining(["json", "html"]));
  });

  it("checks the mutation checker roots and refuses stale includes and empty targets", async () => {
    const temporary = await createTestTempDirectory("rea-mutation-project-");
    const directory = join(temporary, "checkout#1");
    const verifier = join(
      directory,
      "scripts/verify/mutation-target-tsconfig.mjs",
    );
    const project = join(directory, "mutation.json");
    const config = join(directory, "stryker.config.mjs");
    await mkdir(join(directory, "scripts/verify"), { recursive: true });
    await copyFile(
      join(root, "scripts/verify/mutation-target-tsconfig.mjs"),
      verifier,
    );
    await symlink(
      join(root, "node_modules"),
      join(directory, "node_modules"),
      process.platform === "win32" ? "junction" : "dir",
    );
    await Promise.all([
      writeFile(
        config,
        'export default { tsconfigFile: "mutation.json", mutate: ["target.ts:1-1"] };',
      ),
      writeFile(join(directory, "main.ts"), 'import "./target.js";'),
      writeFile(join(directory, "target.ts"), "export const value = 1;"),
    ]);

    const verify = () =>
      promisify(execFile)(process.execPath, [verifier], {
        cwd: root,
        encoding: "utf8",
      });
    await writeFile(
      project,
      '{ // TypeScript accepts JSONC.\n "include": ["./target.*"] }',
    );
    await expect(verify()).resolves.toMatchObject({ stderr: "" });

    await writeFile(
      project,
      JSON.stringify({
        include: ["main.ts", "target.ts", "retired.ts"],
        exclude: ["target.ts"],
      }),
    );
    await expect(verify()).rejects.toMatchObject({
      code: 1,
      stderr: expect.stringMatching(
        /mutation\.json has a missing include entry: retired\.ts[\s\S]*stryker\.config\.mjs requires target\.ts as a root file in mutation\.json/u,
      ),
    });
    await writeFile(
      config,
      'export default { tsconfigFile: "mutation.json", mutate: [] };',
    );
    await expect(verify()).rejects.toMatchObject({
      code: 1,
      stderr: expect.stringContaining(
        "must select at least one mutation target",
      ),
    });
  });

  it("fails closed when an owned mutation method is missing", async () => {
    const directory = await createTestTempDirectory("rea-mutation-selector-");
    const source = join(directory, "source.ts");
    await writeFile(source, "class Present { run() {} }\n");

    const result = runNode(
      `import { mutationRanges } from "./scripts/lib/reverse-tools-mutation-targets.mjs";
       const [source] = process.argv.slice(1);
       try {
         mutationRanges(source, [{ kind: "method", owner: "Missing", name: "run" }]);
         throw new Error("missing owner unexpectedly selected");
       } catch (error) {
         if (!(error instanceof Error) || !error.message.includes("found 0")) throw error;
         process.stdout.write(error.message);
       }`,
      source,
    );
    expect(result).toMatch(/found 0/u);
  });

  it("fails closed when an owned mutation method is ambiguous", async () => {
    const directory = await createTestTempDirectory("rea-mutation-selector-");
    const source = join(directory, "source.ts");
    await writeFile(source, "class Owner { run() {} run(value: string) {} }\n");

    const result = runNode(
      `import { mutationRanges } from "./scripts/lib/reverse-tools-mutation-targets.mjs";
       const [source] = process.argv.slice(1);
       try {
         mutationRanges(source, [{ kind: "method", owner: "Owner", name: "run" }]);
         throw new Error("ambiguous target unexpectedly selected");
       } catch (error) {
         if (!(error instanceof Error) || !error.message.includes("found 2")) throw error;
         process.stdout.write(error.message);
       }`,
      source,
    );
    expect(result).toMatch(/found 2/u);
  });
});
