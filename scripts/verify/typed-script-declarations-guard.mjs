// @ts-check
import { readFile } from "node:fs/promises";
import { join, relative, sep } from "node:path";
import ts from "typescript6";

/**
 * Check that TypeScript reads and checks the implementation of each of the
 * scripts covered by `tsconfig.scripts.json`.
 *
 * @param {string} root
 * @returns {Promise<string[]>}
 */
export const typedScriptFailures = async (root) => {
  const scriptsTsconfig =
    /** @type {{ readonly files?: readonly unknown[] }} */ (
      JSON.parse(await readFile(join(root, "tsconfig.scripts.json"), "utf8"))
    );
  /** @type {string[]} */
  const failures = [];
  const inputs = new Set(scriptsTsconfig.files);
  for (const scriptPath of inputs) {
    if (typeof scriptPath !== "string") continue;
    const path = join(root, scriptPath);
    const source = await readFile(path, "utf8");
    if (!/^(?:#![^\n]*\n)?\/\/ @ts-check\r?\n/u.test(source))
      failures.push(
        `${scriptPath} must start with // @ts-check after any shebang`,
      );
    for (const suffix of [".d.mts", ".d.ts"]) {
      /** @type {string} */
      const declaration = scriptPath.replace(/\.(?:mjs|js)$/u, suffix);
      if (
        declaration !== scriptPath &&
        ts.sys.fileExists(join(root, declaration))
      )
        failures.push(
          `${declaration} hides the script implementation. Use inline JSDoc instead.`,
        );
    }
    // A newly imported implementation used to inherit checkJs from the script project.
    for (const { fileName } of ts.preProcessFile(source, true, true)
      .importedFiles) {
      if (!fileName.startsWith(".")) continue;
      const module = ts.resolveModuleName(
        fileName,
        path,
        {
          allowJs: true,
          moduleResolution: ts.ModuleResolutionKind.NodeNext,
        },
        ts.sys,
      ).resolvedModule;
      if (!module || !/\.[cm]?js$/u.test(module.extension)) continue;
      const dependency = relative(root, module.resolvedFileName)
        .split(sep)
        .join("/");
      if (!inputs.has(dependency))
        failures.push(
          `List ${dependency} in tsconfig.scripts.json because ${scriptPath} imports it.`,
        );
    }
  }
  return failures;
};
