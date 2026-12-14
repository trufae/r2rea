import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import bundles from "./bundles.json" with { type: "json" };

/** Stage the original producer bytes in the verifier workspace. */
export async function stageRecoveryFixtures(root) {
  for (const [name, content] of Object.entries(bundles.files)) {
    const path = join(root, name);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, content);
  }
  const webpackOutput = join(root, "webpack");
  const splitOutput = join(root, "webpack-code-split");
  const esbuildPath = join(root, "esbuild.js");
  const minifiedPath = join(root, "minified.js");
  return {
    files: [
      {
        name: "minified",
        path: minifiedPath,
        expectedFormat: "unknown",
        expectedModules: 1,
      },
      {
        name: "webpack",
        path: join(webpackOutput, "bundle.js"),
        expectedFormat: "webpack5",
        expectedModules: 2,
      },
      {
        name: "esbuild-scope-hoisted",
        path: esbuildPath,
        expectedFormat: "unknown",
        expectedModules: 1,
      },
      {
        name: "heuristic-aggressive",
        path: minifiedPath,
        expectedFormat: "unknown",
        expectedModules: 1,
        options: { extraction_mode: "heuristic", rewrite_level: "aggressive" },
      },
      {
        name: "inspection-minimal",
        path: join(webpackOutput, "bundle.js"),
        expectedFormat: "webpack5",
        expectedModules: 2,
        options: { extraction_mode: "inspection", rewrite_level: "minimal" },
      },
    ],
    codeSplit: {
      name: "webpack-code-split",
      path: join(splitOutput, "main.js"),
      additional_paths: [
        join(splitOutput, "312.chunk.js"),
        join(splitOutput, "runtime.js"),
        join(splitOutput, "shared.js"),
      ],
      expectedFormat: "webpack5",
      expectedModules: 4,
    },
    toolchains: { esbuild: bundles.esbuild, webpack: bundles.webpack },
  };
}
