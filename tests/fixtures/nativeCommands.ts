import { EventEmitter } from "node:events";
import { ProviderProcessSupervisor } from "../../src/process/ProviderProcess.js";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import type {
  BinaryTarget,
  HeaderArchitecture,
} from "../../src/domain/binaryTargetTypes.js";
import type { InspectSignature } from "../../src/domain/native/nativeInspection.js";
import { ok } from "../../src/domain/result.js";
import type {
  NativeCommandCapture,
  NativeCommandOptions,
  NativeCommandRunner,
  ResolvedTool,
} from "../../src/providers/NativeCommandRunner.js";

/** Resolver seam for fixtures with identical invocation and physical paths. */
export const nativeResolvedToolFixture = (
  path: string,
  sha256: string,
): ResolvedTool => ({ invocationPath: path, resolvedPath: path, sha256 });

/** Replay captured native command outputs through the production runner seam. */
export class NativeFixtureRunner implements NativeCommandRunner {
  constructor(
    private readonly overrides: Readonly<Record<string, string>> = {},
    private readonly exitCode = 0,
  ) {}

  async run(
    tool: string,
    arguments_: readonly string[],
    _options?: NativeCommandOptions,
  ) {
    if (tool === "rabin2" && arguments_[0] === "-jEiT") {
      const selector = arguments_.indexOf("-f");
      const offset =
        selector < 0 ? undefined : Number(arguments_[selector + 1]?.slice(1));
      const discovery = JSON.parse(
        this.overrides.rabin2 ?? (await nativeFixture("rabin2-fat.json")),
      ) as { bins: { offset?: number; size: number }[] };
      const slice =
        discovery.bins.find((row) => row.offset === offset) ??
        discovery.bins.find((row) => row.offset === undefined);
      const inventory =
        this.overrides["rabin2:-jEiT"] ??
        JSON.stringify({
          imports: [],
          exports: [{ name: "_main" }, { name: "_$s4Test3fooyyF" }],
        });
      const output =
        offset === undefined
          ? inventory
          : JSON.stringify({
              subbin: { offset, size: slice?.size },
              ...JSON.parse(inventory),
            });
      return ok({
        ...capture(tool, arguments_, output),
        exitCode: this.exitCode,
      });
    }
    const output =
      this.overrides[`${tool}:${arguments_[0] ?? ""}`] ??
      this.overrides[tool] ??
      (await outputFor(tool, arguments_));
    return ok({
      ...capture(tool, arguments_, output),
      exitCode: this.exitCode,
    });
  }
}

const outputFor = async (
  tool: string,
  arguments_: readonly string[],
): Promise<string> => {
  if (tool === "rabin2") return nativeFixture("rabin2-fat.json");
  if (tool === "dyld_info")
    return nativeFixture(
      arguments_[0] === "-imports" ? "dyld-imports.txt" : "dyld-exports.txt",
    );
  if (tool === "swift-demangle") return nativeFixture("demangle.txt");
  if (tool === "plutil") return nativeFixture("plist.json");
  if (tool === "codesign") {
    if (arguments_.includes("--entitlements"))
      return nativeFixture("entitlements.xml");
    if (arguments_.includes("-r-"))
      return "designated => identifier com.example.fixture\n";
    return nativeFixture("codesign.txt");
  }
  throw new Error(`Unexpected fixture tool ${tool}`);
};

/**
 * codesign prints display diagnostics to stderr and requirements or
 * entitlements to stdout.
 */
const fixtureStreams = (
  tool: string,
  arguments_: readonly string[],
  output: string,
) => {
  const stderr =
    tool === "codesign" &&
    !arguments_.includes("-r-") &&
    !arguments_.includes("--entitlements");
  return {
    stdout: stderr ? "" : output,
    stderr: stderr ? output : "",
    stdoutBytes: Buffer.byteLength(stderr ? "" : output),
    stderrBytes: Buffer.byteLength(stderr ? output : ""),
  };
};

const capture = (
  tool: string,
  arguments_: readonly string[],
  output: string,
): NativeCommandCapture => ({
  tool,
  executable: `/usr/bin/${tool}`,
  executableSha256: "a".repeat(64),
  toolVersion: null,
  versionReason: "fixture",
  arguments: [...arguments_],
  ...fixtureStreams(tool, arguments_, output),
  exitCode: 0,
  signal: null,
});

/** Build the Mach-O target identity used by native boundary fixtures. */
export const nativeMachoTarget = (
  path: string,
  sourcePath?: string,
): BinaryTarget & {
  readonly kind: "executable";
  readonly format: "mach-o";
  readonly architecture: HeaderArchitecture;
} => ({
  path,
  ...(sourcePath === undefined ? {} : { sourcePath }),
  sha256: "0".repeat(64),
  kind: "executable",
  format: "mach-o",
  architecture: "arm64",
  availableArchitectures: ["x86_64", "arm64"],
});

/** Register the actual bytes of a filesystem-backed native test target. */
export const nativeMachoTargetForFile = async (
  path: string,
  sourcePath?: string,
): Promise<ReturnType<typeof nativeMachoTarget>> => ({
  ...nativeMachoTarget(path, sourcePath),
  sha256: createHash("sha256")
    .update(await readFile(path))
    .digest("hex"),
});

/** Load one captured native tool output. */
export const nativeFixture = (name: string): Promise<string> =>
  readFile(new URL(`./native-macos/${name}`, import.meta.url), "utf8");

/** Parsed signature facts for lifecycle controls that do not invoke native tools. */
export const signatureInspectionFixture = (): InspectSignature => ({
  signed: true,
  identifier: "rea.lifecycle-fixture",
  team_identifier: null,
  format: "Mach-O thin (arm64)",
  cdhashes: ["0123456789abcdef"],
  hash_algorithms: ["sha256"],
  authorities: [],
  designated_requirement: null,
  entitlements: null,
  timestamp: null,
  hardened_runtime: null,
  slices: {
    described: "arm64",
    architectures: [],
    unmapped: false,
    checked: [],
    unsigned: [],
  },
  provenance: [],
  limitations: ["Controlled parsed facts; no native signing tool invoked."],
});

/** Model an already-exited process whose cleanup can be retried, without starting a process. */
export const exitedNativeCommandCleanupFixture = (reason: string) => {
  const process = Object.assign(new EventEmitter(), {
    exitCode: 1,
    signalCode: null,
    stdout: null,
    stderr: null,
    kill: () => {
      throw new Error("Exited fixture must not be signalled");
    },
  });
  const cleanup = { allowed: false, attempts: 0 };
  const owner = new ProviderProcessSupervisor({
    process,
    ownsProcessLifetime: true,
    cleanup: async () => {
      cleanup.attempts++;
      return cleanup.allowed
        ? { cleaned: true, signaled: false }
        : { cleaned: false, reason };
    },
  });
  process.emit("close", 1, null);
  return { owner, cleanup };
};
