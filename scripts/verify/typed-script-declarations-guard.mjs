// @ts-check
import { access, readFile } from "node:fs/promises";
import { join } from "node:path";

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
  for (const scriptPath of scriptsTsconfig.files ?? []) {
    if (typeof scriptPath !== "string") continue;
    const source = await readFile(join(root, scriptPath), "utf8");
    if (!/^(?:#![^\n]*\n)?\/\/ @ts-check\r?\n/u.test(source))
      failures.push(
        `${scriptPath} must start with // @ts-check after any shebang`,
      );
    for (const suffix of [".d.mts", ".d.ts"]) {
      /** @type {string} */
      const declarationPath = scriptPath.replace(/\.(?:mjs|js)$/u, suffix);
      if (declarationPath === scriptPath) continue;
      try {
        await access(join(root, declarationPath));
        failures.push(
          `${declarationPath} hides the script implementation. Use inline JSDoc instead.`,
        );
      } catch {
        // No sibling declaration file.
      }
    }
  }
  return failures;
};
