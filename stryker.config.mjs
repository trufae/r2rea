import { mutationRanges } from "./scripts/lib/reverse-tools-mutation-targets.mjs";

const config = {
  $schema: "./node_modules/@stryker-mutator/core/schema/stryker-schema.json",
  testRunner: "vitest",
  plugins: [
    "@stryker-mutator/typescript-checker",
    "@stryker-mutator/vitest-runner",
  ],
  vitest: {
    configFile: "vitest.reverse-tools.config.ts",
    related: true,
  },
  checkers: ["typescript"],
  tsconfigFile: "tsconfig.reverse-tools-mutation.json",
  typescriptChecker: {
    prioritizePerformanceOverAccuracy: true,
  },
  coverageAnalysis: "perTest",
  thresholds: { break: null },
  ignorePatterns: ["/.cache/rea-command-locks/**", "/coverage/**"],
  concurrency: 2,
  timeoutMS: 30000,
  reporters: ["clear-text", "progress", "html", "json"],
  jsonReporter: { fileName: "reports/mutation/reverse-tools.json" },
  htmlReporter: { fileName: "reports/mutation/reverse-tools.html" },
};

export default {
  ...config,
  mutate: [
    ...mutationRanges("src/application/reverse/ReverseEngineeringService.ts", [
      {
        kind: "method",
        owner: "ReverseEngineeringService",
        name: "inspectWithRadare2",
      },
      {
        kind: "method",
        owner: "ReverseEngineeringService",
        name: "executeRadare2Command",
      },
      {
        kind: "method",
        owner: "ReverseEngineeringService",
        name: "#observe",
      },
      {
        kind: "method",
        owner: "ReverseEngineeringService",
        name: "retryCleanup",
      },
      {
        kind: "guard",
        owner: "ReverseEngineeringService",
        method: "#observeProvider",
        condition: "signal?.aborted",
        direct: true,
      },
      {
        kind: "guard",
        owner: "ReverseEngineeringService",
        method: "#observeProvider",
        condition: "!cleanup.ok",
      },
      {
        kind: "declaration",
        owner: "ReverseEngineeringService",
        method: "#observeProvider",
        name: "absolutePath",
      },
      {
        kind: "declaration",
        owner: "ReverseEngineeringService",
        method: "#observeProvider",
        name: "cleanup",
      },
      {
        kind: "try",
        owner: "ReverseEngineeringService",
        method: "#observeProvider",
        assignment: "digest",
      },
      {
        kind: "try",
        owner: "ReverseEngineeringService",
        method: "#observeProvider",
        callee: "this.#run",
      },
      {
        kind: "expression",
        text: "snapshot.signal !== null && snapshot.signal !== undefined",
      },
    ]),
    ...mutationRanges("src/process/ExecFileOutput.ts", [
      {
        kind: "declaration",
        name: "execFileOutputFailure",
      },
    ]),
    ...mutationRanges("src/server/createServer.ts", [
      {
        kind: "declaration",
        name: "providerEnvironment",
      },
    ]),
    ...mutationRanges("src/server/externalMutationToolHandler.ts", [
      {
        kind: "declaration",
        name: "createExternalMutationToolHandler",
      },
    ]),
    ...mutationRanges("src/server/serviceToolBindings.ts", [
      {
        kind: "declaration",
        name: "prepareRadare2Command",
      },
    ]),
  ],
};
