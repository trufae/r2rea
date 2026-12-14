import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import ts from "typescript6";

const rootUrl = new URL("../../", import.meta.url);
const root = fileURLToPath(rootUrl);
const configName = "stryker.config.mjs";
const diagnosticsHost = {
  getCanonicalFileName: (path) => path,
  getCurrentDirectory: ts.sys.getCurrentDirectory,
  getNewLine: () => ts.sys.newLine,
};

// Stryker's range selectors read source paths relative to the repository.
process.chdir(root);
const { default: config } = await import(new URL(configName, rootUrl).href);
if (typeof config.tsconfigFile !== "string" || !config.tsconfigFile)
  throw new Error(`${configName} must name a TypeScript checker project`);
if (!Array.isArray(config.mutate) || config.mutate.length === 0)
  throw new Error(`${configName} must select at least one mutation target`);

const projectPath = resolve(root, config.tsconfigFile);
const projectName = relative(root, projectPath);
const project = ts.getParsedCommandLineOfConfigFile(
  projectPath,
  {},
  {
    ...ts.sys,
    onUnRecoverableConfigFileDiagnostic: (diagnostic) => {
      throw new Error(ts.formatDiagnostic(diagnostic, diagnosticsHost));
    },
  },
);
if (project.errors.length > 0)
  throw new Error(ts.formatDiagnostics(project.errors, diagnosticsHost));

const failures = [];
// TypeScript silently drops unmatched include entries.
for (const entry of project.raw.include ?? []) {
  const path = resolve(dirname(projectPath), entry);
  if (
    !/[*?]/u.test(entry) &&
    !ts.sys.fileExists(path) &&
    !ts.sys.directoryExists(path)
  )
    failures.push(`${projectName} has a missing include entry: ${entry}`);
}

// A transitive import can be in the program without a Stryker file watcher.
const fileKey = (path) =>
  ts.sys.useCaseSensitiveFileNames ? path : path.toLowerCase();
const files = new Set(project.fileNames.map((path) => fileKey(resolve(path))));
const targets = new Set(
  config.mutate.map((target) => {
    const match = /^(.+):\d+-\d+$/u.exec(target);
    if (!match)
      throw new Error(
        `${configName} has an unreadable mutation target: ${target}`,
      );
    return match[1];
  }),
);
for (const target of [...targets].sort()) {
  if (!files.has(fileKey(resolve(root, target))))
    failures.push(
      `${configName} requires ${target} as a root file in ${projectName}`,
    );
}

if (failures.length > 0) {
  console.error(`Mutation project guard failed:\n${failures.join("\n")}`);
  process.exitCode = 1;
} else {
  console.log(`Mutation project guard passed for ${configName}.`);
}
