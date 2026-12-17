// @ts-check
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { createEvidence } from "#dist/domain/evidence.js";
import {
  createEvidenceBundle,
  serializeEvidenceBundle,
} from "#dist/domain/evidenceBundle.js";
import { unknownTarget } from "#dist/domain/targetIdentity.js";

/**
 * Round-trip the evidence bundle through the packaged CLI.
 * @param {{
 *   readonly commands: {
 *     run(
 *       command: string,
 *       arguments_: readonly string[],
 *       environment?: NodeJS.ProcessEnv,
 *     ): Promise<string>;
 *   };
 *   readonly cli: string;
 *   readonly evidenceRoot: string;
 *   readonly environment: NodeJS.ProcessEnv;
 * }} options
 */
export async function verifyPackageEvidence({
  commands,
  cli,
  evidenceRoot,
  environment,
}) {
  const sourceBundle = createEvidenceBundle([
    createEvidence(
      unknownTarget("not-observed"),
      { id: "package", name: "Package verifier", version: "1" },
      { operation: "health", parameters: {}, result: true },
    ),
  ]);
  const sourceBundlePath = join(evidenceRoot, "source.json");
  const canonicalBundlePath = join(evidenceRoot, "canonical.json");
  await writeFile(sourceBundlePath, serializeEvidenceBundle(sourceBundle));
  const importedBundle = JSON.parse(
    await commands.run(
      cli,
      ["evidence-import", sourceBundlePath, "--json"],
      environment,
    ),
  );
  const exportedBundle = JSON.parse(
    await commands.run(
      cli,
      ["evidence-export", sourceBundlePath, canonicalBundlePath, "--json"],
      environment,
    ),
  );
  const comparedBundle = JSON.parse(
    await commands.run(
      cli,
      ["compare", sourceBundlePath, canonicalBundlePath, "--json"],
      environment,
    ),
  );
  if (
    importedBundle.imported !== 1 ||
    importedBundle.total !== 1 ||
    exportedBundle.records !== 1 ||
    (await readFile(canonicalBundlePath, "utf8")) !==
      serializeEvidenceBundle(sourceBundle) ||
    comparedBundle.status !== "unchanged" ||
    comparedBundle.summary?.records_unchanged !== 1
  )
    throw new Error(
      "packaged CLI evidence bundle comparison round trip failed",
    );
}
