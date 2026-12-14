#!/usr/bin/env node

import { execFile } from "node:child_process";
import {
  chmod,
  cp,
  lstat,
  mkdir,
  readFile,
  readdir,
  rename,
  writeFile,
} from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs, promisify } from "node:util";
import { portableDependencies } from "./lib/portable-dependencies.mjs";
import { hashPortableFile } from "./lib/portable-inventory.mjs";

const exec = promisify(execFile);
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const { values } = parseArgs({
  options: {
    "node-directory": { type: "string" },
    "output-directory": { type: "string" },
  },
});
const supported = process.platform === "darwin" || process.platform === "linux";
if (
  !supported ||
  !values["node-directory"] ||
  !values["output-directory"] ||
  !process.env.npm_execpath
)
  throw new Error(
    "Run npm run package:portable:posix -- --node-directory <official extracted Node distribution> --output-directory <new directory> on macOS or Linux.",
  );

const runtime = resolve(values["node-directory"]);
const output = resolve(values["output-directory"]);
const node = join(runtime, "bin", "node");
const options = { cwd: root, maxBuffer: 16 * 1024 * 1024 };
const probe = JSON.parse(
  (
    await exec(
      node,
      [
        "-p",
        "JSON.stringify({version:process.version,platform:process.platform,arch:process.arch})",
      ],
      options,
    )
  ).stdout,
);
const pinnedNode = (await readFile(join(root, ".nvmrc"), "utf8")).trim();
if (
  probe.version !== `v${pinnedNode}` ||
  probe.platform !== process.platform ||
  probe.arch !== process.arch
)
  throw new Error(
    `Use the official ${process.platform} ${process.arch} Node ${pinnedNode} distribution.`,
  );
await lstat(join(runtime, "LICENSE"));
await exec(node, ["scripts/check-dependency-install.mjs"], options);
const [packed] = JSON.parse(
  (
    await exec(
      node,
      [
        process.env.npm_execpath,
        "pack",
        "--dry-run",
        "--ignore-scripts",
        "--json",
      ],
      options,
    )
  ).stdout,
);
const packagePaths = new Set(packed.files.map(({ path }) => path));
for (const path of [
  "dist/cli-runtime/cli.js",
  "dist/mcp/main.js",
  "scripts/rea.mjs",
  "skills/r2rea/SKILL.md",
])
  if (!packagePaths.has(path))
    throw new Error(
      `Package is missing ${path}; run npm run build:cached first.`,
    );

const lock = JSON.parse(
  await readFile(join(root, "package-lock.json"), "utf8"),
);
const libc =
  process.platform === "linux"
    ? (process.report?.getReport?.().header?.glibcVersionRuntime
      ? "glibc"
      : "musl")
    : undefined;
const dependencies = await portableDependencies(
  root,
  lock,
  process.platform,
  process.arch,
  libc,
);

await mkdir(output);
const app = join(output, "app");
await mkdir(app);
for (const { path } of packed.files) {
  await mkdir(dirname(join(app, path)), { recursive: true });
  await cp(join(root, path), join(app, path));
}
for (const { path } of dependencies) {
  const source = join(root, path);
  await mkdir(dirname(join(app, path)), { recursive: true });
  await cp(source, join(app, path), {
    recursive: true,
    dereference: true,
    filter: (item) =>
      item === source ||
      !item
        .slice(source.length + 1)
        .split(/[\\/]/u)
        .includes("node_modules"),
  });
}

await mkdir(join(output, "runtime"));
await cp(node, join(output, "runtime", "node"));
await chmod(join(output, "runtime", "node"), 0o755);
await cp(join(runtime, "LICENSE"), join(output, "runtime", "LICENSE"));
await cp(
  join(root, "scripts/lib/portable-node-bootstrap.mjs"),
  join(output, "runtime", "launch.mjs"),
);
const launcher = join(output, "r2rea");
await writeFile(
  launcher,
  `#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$here/runtime/node" "$here/runtime/launch.mjs" "$@"
`,
  "utf8",
);
await chmod(launcher, 0o755);
await cp(
  join(root, "docs/getting-started/portable-posix.md"),
  join(output, "README.md"),
);

const files = [];
async function inventory(directory, prefix = "") {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = prefix + entry.name;
    if (entry.isDirectory())
      await inventory(join(directory, entry.name), `${path}/`);
    else if (entry.isFile()) {
      files.push({
        path,
        ...(await hashPortableFile(join(directory, entry.name))),
      });
    } else
      throw new Error(`Portable output contains a non-regular entry: ${path}`);
  }
}
await inventory(output);
files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
const pendingManifest = join(output, "portable.json.tmp");
await writeFile(
  pendingManifest,
  `${JSON.stringify(
    {
      package: packed.name,
      version: packed.version,
      runtime: probe,
      dependencies,
      files,
    },
    null,
    2,
  )}\n`,
  "utf8",
);
await rename(pendingManifest, join(output, "portable.json"));
console.log(`Portable directory prepared: ${output}`);
