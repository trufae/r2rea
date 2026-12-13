import { createHash } from "node:crypto";
import {
  access,
  chmod,
  mkdir,
  readFile,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, dirname, join, relative } from "node:path";

import { expect, expectTypeOf, it, vi } from "vitest";

import {
  digestFile,
  EXECUTABLE_OBSERVATION_TIMING,
  type ReverseEngineeringProcesses,
  VERSION_PROBE_FAILURE_REASONS,
} from "../../../src/application/reverse/ReverseEngineeringService.js";
import { AnalysisOutputError } from "../../../src/domain/analysisErrorCore.js";
import { primaryAnalysisError } from "../../../src/domain/analysisErrorBase.js";
import { projectAnalysisError } from "../../../src/domain/analysisErrorProjection.js";
import { AnalysisCleanupRelease } from "../../../src/domain/analysisCleanupRelease.js";
import { DarwinProcessOwnershipInspectionError } from "../../../src/process/DarwinProcessRunTokenReader.js";
import { lookupExecutable } from "../../../src/process/ExecutableLookup.js";
import { RADARE2_VERSION_PROBE } from "../../../src/radare2/Radare2Command.js";
import { OwnedCommandFailure } from "../../../src/process/OwnedCommand.js";
import type { ProviderProcessSupervisor } from "../../../src/process/ProviderProcess.js";
import { awaitAcknowledgement } from "../../fixtures/lifecycleAcknowledgement.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { spawnFailure } from "../../support/process/spawnFailure.js";
import {
  type FakeCommandOptions,
  radare2ExecutableFixture,
  versionProbeCount,
  versionProbeRunner,
} from "../../support/radare2ToolIdentity.js";
import { providerSnapshot } from "../../support/reverseEngineeringCompositionFixtures.js";
import { TestReverseEngineeringService } from "../../support/reverseEngineeringService.js";

/** Wait for launched work, failing instead of hanging past a bounded deadline. */
const within = async <Value>(
  operation: Promise<Value>,
  boundary: string,
): Promise<Value> => {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      operation,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(
          () => reject(new Error(`${boundary} did not settle in time`)),
          2_000,
        );
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
};

/** A gate that a test releases, registered before the work that waits on it. */
const gate = () => {
  let open: (() => void) | undefined;
  const opened = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { opened, open: () => open?.() };
};

// The selected executable is a POSIX mode-0755 file; Windows resolves
// REA_R2_COMMAND separately and is not covered here.
const posix = it.skipIf(process.platform === "win32");

const sha256Of = async (file: string): Promise<string> =>
  createHash("sha256")
    .update(await readFile(file))
    .digest("hex");

posix(
  "records the version from the banner and probes the path it hashed before every command",
  async () => {
    const { executable, path, digest } = await radare2ExecutableFixture();
    // A package version can differ from the engine release.
    const banner = "radare2 0.9.1 @ darwin-arm-64, package: 0.9.1_2 (Homebrew)";
    const run = versionProbeRunner(() => `${banner}\ncommit: abc`);
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: "radare2", PATH: dirname(executable) },
    });
    for (const command of ["iI", "iS"]) {
      const result = await service.executeRadare2Command({
        path,
        command,
        command_timeout_ms: 4_321,
      });
      if (!result.ok) throw result.error;
      expect(result.value.provider).toEqual({
        id: "radare2",
        name: "Radare2",
        version: "0.9.1",
      });
      expect(result.value.parameters).toMatchObject({
        provider_executable: "radare2",
        provider_executable_path: executable,
        provider_executable_sha256: await digest(),
        provider_version_banner: banner,
        provider_version_banner_truncated: false,
        provider_identity: "banner",
      });
      // The digest and banner precede the command, which Evidence states.
      expect(result.value.limitations).toContain(EXECUTABLE_OBSERVATION_TIMING);
    }
    // Each call probes, then runs its command, both from the resolved path
    // and within the call's budget.
    expect(
      run.mock.calls.map(([command, args, options]) => [
        command,
        args[0] === "-v" ? "-v" : args.at(-2),
        options?.timeout,
      ]),
    ).toEqual([
      [executable, "-v", 4_321],
      [executable, "iI", 4_321],
      [executable, "-v", 4_321],
      [executable, "iS", 4_321],
    ]);

    await writeFile(executable, "#!/bin/sh\nexit 1\n");
    const changed = await service.executeRadare2Command({
      path,
      command: "iI",
    });
    if (!changed.ok) throw changed.error;
    expect(changed.value.parameters.provider_executable_sha256).toBe(
      await digest(),
    );
    expect(versionProbeCount(run)).toBe(3);
  },
);

posix(
  "gives a fake runner's results to its commands when an executable radare2 is first on PATH",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    const results = ["first result", "second result"];
    const run = vi.fn(
      async (
        _command: string,
        _args: readonly string[],
        _options?: FakeCommandOptions,
      ) => ({ stdout: results.shift() ?? "unexpected call", stderr: "" }),
    );
    // As on a developer machine with Radare2 installed; no lookup is injected.
    const service = new TestReverseEngineeringService({
      run,
      environment: {
        PATH: `${dirname(executable)}${delimiter}${process.env.PATH ?? ""}`,
      },
    });
    for (const [command, stdout] of [
      ["iI", "first result"],
      ["iS", "second result"],
    ] as const) {
      const result = await service.executeRadare2Command({ path, command });
      if (!result.ok) throw result.error;
      expect(result.value.normalized_result).toMatchObject({ stdout });
      expect(result.value.parameters).not.toHaveProperty(
        "provider_executable_path",
      );
    }
    expect(
      run.mock.calls.map(([command, args]) => [command, args.at(-2)]),
    ).toEqual([
      ["radare2", "iI"],
      ["radare2", "iS"],
    ]);
    // The service accepts a runner only together with its lookup.
    expectTypeOf<{
      readonly run: typeof run;
    }>().not.toExtend<ReverseEngineeringProcesses>();
  },
);

posix.each([
  [
    "radare2 6.2.7 +40837 abi:208 @ darwin-arm_64",
    "radare2 6.2.7 +40837 abi:208 @ darwin-arm_64",
    { id: "radare2", name: "Radare2", version: "6.2.7" },
    "banner",
    "comes from its -v banner",
  ],
  [
    // A version with a package suffix.
    "radare2 0.9.1 @ darwin-arm-64, package: 0.9.1_2 (Homebrew)",
    "radare2 0.9.1 @ darwin-arm-64, package: 0.9.1_2 (Homebrew)",
    { id: "radare2", name: "Radare2", version: "0.9.1" },
    "banner",
    "comes from its -v banner",
  ],
  [
    "Warning: 123 plugins could not be loaded",
    "Warning: 123 plugins could not be loaded",
    { id: "radare2", name: "Radare2", version: null },
    "assumed",
    RADARE2_VERSION_PROBE.assumedIdentity,
  ],
  [
    "Processing 3 plugins\nradare2 0.9.1 @ linux-x86-64",
    "Processing 3 plugins",
    { id: "radare2", name: "Radare2", version: null },
    "assumed",
    RADARE2_VERSION_PROBE.assumedIdentity,
  ],
  [
    "radare2 0.9.1",
    "radare2 0.9.1",
    { id: "radare2", name: "Radare2", version: null },
    "assumed",
    RADARE2_VERSION_PROBE.assumedIdentity,
  ],
  [
    "Usage: tool [options]",
    "Usage: tool [options]",
    { id: "radare2", name: "Radare2", version: null },
    "assumed",
    RADARE2_VERSION_PROBE.assumedIdentity,
  ],
  [
    "\nradare2 0.9.1 @ linux-x86-64",
    "",
    { id: "radare2", name: "Radare2", version: null },
    "assumed",
    RADARE2_VERSION_PROBE.assumedIdentity,
  ],
])(
  "runs the command for -v output %j and records what it identified",
  async (stdout, banner, provider, identity, limitation) => {
    const { executable, path } = await radare2ExecutableFixture();
    const run = versionProbeRunner(() => stdout);
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (!result.ok) throw result.error;
    expect(result.value.provider).toEqual(provider);
    expect(result.value.parameters).toMatchObject({
      provider_version_banner: banner,
      provider_identity: identity,
    });
    expect(result.value.limitations).toEqual(
      expect.arrayContaining([expect.stringContaining(limitation)]),
    );
    expect(result.value.normalized_result).toMatchObject({
      stdout: "command output",
    });
  },
);

posix(
  "keeps a failed probe's exit and output and still runs the command",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    const run = vi.fn(
      async (
        _command: string,
        args: readonly string[],
        _options?: FakeCommandOptions,
      ) => {
        if (args[0] === "-v")
          throw Object.assign(new Error("probe exited"), {
            code: 2,
            signal: null,
            stdout: "usage: tool [options]\n",
            stderr: "unknown option -v\n",
          });
        return { stdout: "command output", stderr: "" };
      },
    );
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    for (const command of ["iI", "iS"]) {
      const result = await service.executeRadare2Command({ path, command });
      if (!result.ok) throw result.error;
      expect(result.value.provider).toEqual({
        id: "radare2",
        name: "Radare2",
        version: null,
      });
      expect(result.value.parameters).toMatchObject({
        provider_executable_path: executable,
        provider_version_probe: {
          exit_code: 2,
          signal: null,
          stdout: "usage: tool [options]\n",
          stderr: "unknown option -v\n",
          output_truncated: false,
          completion_status: "complete",
        },
      });
      expect(result.value.parameters).not.toHaveProperty(
        "provider_version_banner",
      );
      expect(result.value.limitations).toContain(EXECUTABLE_OBSERVATION_TIMING);
      expect(result.value.normalized_result).toMatchObject({
        stdout: "command output",
      });
    }
    expect(versionProbeCount(run)).toBe(2);
  },
);

posix(
  "runs each caller's probe under its own deadline and cancellation",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    const firstStarted = gate();
    const secondStarted = gate();
    const release = gate();
    const run = vi.fn(
      async (
        _command: string,
        args: readonly string[],
        options?: FakeCommandOptions,
      ) => {
        if (args[0] !== "-v") return { stdout: "command output", stderr: "" };
        (versionProbeCount(run) === 1 ? firstStarted : secondStarted).open();
        const signal = options?.signal;
        const aborted = new Promise<"aborted">((resolve) => {
          if (signal?.aborted === true) resolve("aborted");
          signal?.addEventListener("abort", () => resolve("aborted"), {
            once: true,
          });
        });
        if ((await Promise.race([release.opened, aborted])) === "aborted")
          throw Object.assign(new Error("aborted"), { code: "ABORT_ERR" });
        return { stdout: "radare2 0.9.1 @ linux-x86-64", stderr: "" };
      },
    );
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const leaving = new AbortController();
    const pending: Promise<unknown>[] = [];
    try {
      const first = service.executeRadare2Command(
        { path, command: "iI", command_timeout_ms: 1_234 },
        { signal: leaving.signal },
      );
      pending.push(first);
      await awaitAcknowledgement(firstStarted.opened, first, "first probe");
      const second = service.executeRadare2Command({
        path,
        command: "iS",
        command_timeout_ms: 5_678,
      });
      pending.push(second);
      await awaitAcknowledgement(secondStarted.opened, second, "second probe");
      leaving.abort("first caller left");
      const left = await within(first, "cancelled first call");
      if (left.ok) throw new Error("Expected the first caller to be cancelled");
      expect(left.error._tag).toBe("AnalysisCancelledError");
      expect(left.error.cause).toBe("first caller left");
      release.open();
      const answered = await within(second, "second call");
      if (!answered.ok) throw answered.error;
      expect(answered.value.provider.version).toBe("0.9.1");
      const probeCalls = run.mock.calls.filter(([, args]) => args[0] === "-v");
      expect(probeCalls.map(([, , options]) => options?.timeout)).toEqual([
        1_234, 5_678,
      ]);
      expect(probeCalls[0]?.[2]?.signal).not.toBe(probeCalls[1]?.[2]?.signal);
    } finally {
      release.open();
      leaving.abort("test cleanup");
      await Promise.allSettled(pending);
      await service.close();
    }
  },
);

posix(
  "reads the working directory only when the PATH search reaches a relative entry, and then checks that entry as written",
  async () => {
    const { executable } = await radare2ExecutableFixture();
    const directory = dirname(executable);
    const workingDirectory = vi.fn((): string => {
      throw Object.assign(new Error("uv_cwd"), { code: "ENOENT" });
    });
    await expect(
      lookupExecutable(
        "radare2",
        workingDirectory,
        `${directory}${delimiter}.`,
      ),
    ).resolves.toEqual({ status: "found", path: executable });
    expect(workingDirectory).not.toHaveBeenCalled();
    // No radare2 under the process's working directory: the search continues.
    await expect(
      lookupExecutable(
        "radare2",
        workingDirectory,
        `.${delimiter}${directory}`,
      ),
    ).resolves.toEqual({ status: "found", path: executable });
    expect(workingDirectory).toHaveBeenCalledOnce();
    // An executable that a relative entry still reaches is what a launch by
    // name runs, so the lookup stops there rather than select a later match.
    const earlier = await radare2ExecutableFixture();
    const reachable = relative(process.cwd(), dirname(earlier.executable));
    await expect(
      lookupExecutable(
        "radare2",
        workingDirectory,
        `${reachable}${delimiter}${directory}`,
      ),
    ).resolves.toMatchObject({ status: "no-working-directory" });
  },
);

posix(
  "ends the PATH search where a spawned search ends, at a symlink loop or an I/O error, but not at a non-executable file",
  async () => {
    const { executable } = await radare2ExecutableFixture();
    const directory = dirname(executable);
    const looped = dirname((await radare2ExecutableFixture()).executable);
    await rm(join(looped, "radare2"));
    await symlink("radare2", join(looped, "radare2"));
    const unexecutable = dirname((await radare2ExecutableFixture()).executable);
    await chmod(join(unexecutable, "radare2"), 0o644);
    const cwd = () => process.cwd();
    // A launch by name fails with ELOOP here, so the later match must not run.
    const stopped = await lookupExecutable(
      "radare2",
      cwd,
      `${looped}${delimiter}${directory}`,
    );
    expect(stopped).toEqual({
      status: "missing",
      checked: [`${join(looped, "radare2")} (ELOOP)`],
      stoppedAt: { candidate: join(looped, "radare2"), code: "ELOOP" },
    });
    await expect(
      lookupExecutable(
        "radare2",
        cwd,
        `${unexecutable}${delimiter}${directory}`,
      ),
    ).resolves.toEqual({ status: "found", path: executable });
    // Without a later match, the first file it moved past is where a launch
    // by name is denied.
    await expect(
      lookupExecutable("radare2", cwd, unexecutable),
    ).resolves.toEqual({
      status: "missing",
      checked: [`${join(unexecutable, "radare2")} (EACCES)`],
      deniedAt: {
        candidate: join(unexecutable, "radare2"),
        reason: "permission",
      },
    });
    // The execute check stops the same way, as at an I/O error on a mount.
    const failing = join(unexecutable, "radare2");
    await expect(
      lookupExecutable(
        "radare2",
        cwd,
        `${unexecutable}${delimiter}${directory}`,
        {
          access: async (target, mode) => {
            if (target === failing)
              throw Object.assign(new Error("i/o error"), { code: "EIO" });
            return access(target, mode);
          },
        },
      ),
    ).resolves.toEqual({
      status: "missing",
      checked: [`${failing} (EIO)`],
      stoppedAt: { candidate: failing, code: "EIO" },
    });
    // Native searches differ at a stale NFS handle, so the lookup stops and
    // a launch by name lets the host's search decide.
    await expect(
      lookupExecutable(
        "radare2",
        cwd,
        `${unexecutable}${delimiter}${directory}`,
        {
          stat: async (target) => {
            if (target === failing)
              throw Object.assign(new Error("stale handle"), {
                code: "ESTALE",
              });
            return stat(target);
          },
        },
      ),
    ).resolves.toEqual({
      status: "missing",
      checked: [`${failing} (ESTALE)`],
      stoppedAt: { candidate: failing, code: "ESTALE" },
    });
  },
);

posix(
  "skips a PATH entry too long for a spawned search's path buffer, but stops at an over-long component",
  async () => {
    const { executable } = await radare2ExecutableFixture();
    const directory = dirname(executable);
    const cwd = () => process.cwd();
    // Longer than PATH_MAX on Linux (4,096 bytes) and macOS (1,024 bytes),
    // whose searches skip it; elsewhere nothing is skipped by length.
    const longEntry = `/${"a".repeat(4_999)}`;
    const skipped =
      process.platform === "linux" || process.platform === "darwin";
    await expect(
      lookupExecutable("radare2", cwd, `${longEntry}${delimiter}${directory}`),
    ).resolves.toEqual(
      skipped
        ? { status: "found", path: executable }
        : {
            status: "missing",
            checked: [`${longEntry}/radare2 (ENAMETOOLONG)`],
            stoppedAt: {
              candidate: `${longEntry}/radare2`,
              code: "ENAMETOOLONG",
            },
          },
    );
    // Within PATH_MAX, a 300-byte component fails as a launch by name does.
    const longComponent = `/${"a".repeat(300)}`;
    await expect(
      lookupExecutable(
        "radare2",
        cwd,
        `${longComponent}${delimiter}${directory}`,
      ),
    ).resolves.toEqual({
      status: "missing",
      checked: [`${longComponent}/radare2 (ENAMETOOLONG)`],
      stoppedAt: {
        candidate: `${longComponent}/radare2`,
        code: "ENAMETOOLONG",
      },
    });
  },
);

posix.each(["cancellation", "deadline"] as const)(
  "stops a stalled executable lookup on its %s without running anything",
  async (interruption) => {
    const { executable, path } = await radare2ExecutableFixture();
    const lookupStarted = gate();
    const release = gate();
    let stalled: Promise<unknown> | undefined;
    const run = versionProbeRunner(() => "radare2 0.9.1 @ linux-x86-64");
    const service = new TestReverseEngineeringService({
      run,
      // The lookup stalls on the executable, as on an unresponsive PATH mount.
      lookup: (command, directory, searchPath, bounds) =>
        lookupExecutable(command, directory, searchPath, {
          ...bounds,
          stat: (target) => {
            if (target !== executable) return stat(target);
            lookupStarted.open();
            const check = release.opened.then(() => stat(target));
            stalled = check;
            return check;
          },
        }),
      environment: { REA_R2_COMMAND: "radare2", PATH: dirname(executable) },
    });
    const caller = new AbortController();
    const pending: Promise<unknown>[] = [];
    try {
      const call = service.executeRadare2Command(
        {
          path,
          command: "iI",
          ...(interruption === "deadline" ? { command_timeout_ms: 50 } : {}),
        },
        { signal: caller.signal },
      );
      pending.push(call);
      await awaitAcknowledgement(
        lookupStarted.opened,
        call,
        "executable lookup",
      );
      if (interruption === "cancellation") caller.abort("stop the lookup");
      const result = await within(call, "interrupted call");
      if (result.ok) throw new Error("Expected the lookup to be interrupted");
      expect(result.error._tag).toBe(
        interruption === "cancellation"
          ? "AnalysisCancelledError"
          : "AnalysisTimeoutError",
      );
      if (interruption === "cancellation")
        expect(result.error.cause).toBe("stop the lookup");
      // The candidate it was checking names the location that stalled.
      expect(result.error.diagnostics).toEqual({
        phase: "executable_lookup",
        executable_lookup_candidate: executable,
        provider_executable: "radare2",
        artifact_path: path,
        artifact_sha256: await sha256Of(path),
      });
      expect(run).not.toHaveBeenCalled();
      // Closing does not wait for the abandoned file-system call.
      await within(service.close(), "service close");
    } finally {
      release.open();
      caller.abort("test cleanup");
      await Promise.allSettled([...pending, stalled]);
      await new Promise((resolve) => setImmediate(resolve));
      await service.close();
    }
  },
);

posix.each([
  ["ENOENT", "its interpreter is missing", undefined],
  ["EACCES", "its interpreter is not executable", 0o644],
] as const)(
  "runs the command as selected when the file the lookup found does not start with %s, because %s, as a spawned search would",
  async (code, _cause, interpreterMode) => {
    const directory = await createTestTempDirectory("rea-radare2-unstarted-");
    const broken = join(directory, "broken");
    const working = join(directory, "working");
    await mkdir(broken);
    await mkdir(working);
    // The host fails to start the script: its interpreter is absent, or
    // present without execute permission.
    const interpreter = join(directory, "rea-sh");
    if (interpreterMode !== undefined)
      await writeFile(interpreter, "#!/bin/sh\n", { mode: interpreterMode });
    await writeFile(join(broken, "radare2"), `#!${interpreter}\n`, {
      mode: 0o755,
    });
    await writeFile(
      join(working, "radare2"),
      '#!/bin/sh\nif [ "$1" = -v ]; then echo "radare2 0.9.1 @ test-host"; else echo "working radare2"; fi\n',
      { mode: 0o755 },
    );
    const path = join(directory, "sample.bin");
    await writeFile(path, "sample");
    const service = new TestReverseEngineeringService({
      environment: {
        REA_R2_COMMAND: "radare2",
        PATH: [broken, working].join(delimiter),
      },
    });
    try {
      const result = await service.executeRadare2Command({
        path,
        command: "iI",
      });
      if (!result.ok) throw result.error;
      expect(result.value.normalized_result).toMatchObject({
        stdout: "working radare2\n",
      });
      // REA did not identify the file the host chose.
      expect(result.value.provider.version).toBeNull();
      expect(result.value.parameters).toMatchObject({
        provider_executable: "radare2",
        provider_identity: "assumed",
        executable_lookup_candidate: join(broken, "radare2"),
        executable_lookup_code: code,
        executable_lookup_candidate_sha256: await sha256Of(
          join(broken, "radare2"),
        ),
      });
      expect(result.value.parameters).not.toHaveProperty(
        "provider_executable_path",
      );
      // A limitation names the skipped file and its launch error.
      expect(
        result.value.limitations.some(
          (limitation) =>
            limitation.includes(join(broken, "radare2")) &&
            limitation.includes(code),
        ),
      ).toBe(true);
    } finally {
      await service.close();
    }
  },
);

posix(
  "keeps where a stopped PATH search stopped when the command runs by name",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    const looped = dirname((await radare2ExecutableFixture()).executable);
    await rm(join(looped, "radare2"));
    await symlink("radare2", join(looped, "radare2"));
    const run = versionProbeRunner(() => "radare2 0.9.1 @ linux-x86-64");
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: {
        REA_R2_COMMAND: "radare2",
        PATH: `${looped}${delimiter}${dirname(executable)}`,
      },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (!result.ok) throw result.error;
    // Nothing was probed; the host's search decides what runs by name.
    expect(run.mock.calls.map(([command]) => command)).toEqual(["radare2"]);
    expect(result.value.provider.version).toBeNull();
    expect(result.value.parameters).toMatchObject({
      executable_lookup_candidate: join(looped, "radare2"),
      executable_lookup_code: "ELOOP",
    });
    expect(
      result.value.limitations.some(
        (limitation) =>
          limitation.includes(join(looped, "radare2")) &&
          limitation.includes("ELOOP"),
      ),
    ).toBe(true);
  },
);

posix.each([
  [
    "a file without execute permission",
    "permission",
    (file: string) => chmod(file, 0o644),
  ],
  [
    "a directory",
    "not-regular-file",
    async (file: string) => {
      await rm(file);
      await mkdir(file);
    },
  ],
] as const)(
  "keeps the PATH candidate a launch by name is denied when the search finds only %s",
  async (_case, reason, deny) => {
    const { executable, path } = await radare2ExecutableFixture();
    await deny(executable);
    // Every native search moves past the candidate, then fails with EACCES.
    const run = vi.fn(
      async (
        _command: string,
        _args: readonly string[],
        _options?: FakeCommandOptions,
      ): Promise<never> => {
        throw Object.assign(new Error("spawn EACCES"), { code: "EACCES" });
      },
    );
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: "radare2", PATH: dirname(executable) },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (result.ok) throw new Error("Expected the launch to fail");
    expect(run.mock.calls.map(([command]) => command)).toEqual(["radare2"]);
    expect(result.error.diagnostics).toMatchObject({
      provider_executable: "radare2",
      executable_lookup_denied_candidate: executable,
      executable_lookup_denied_reason: reason,
    });
    // The denied file is where access must be granted, not the file that ran.
    expect(result.error.diagnostics).not.toHaveProperty(
      "provider_executable_path",
    );
  },
);

posix.each(["ESTALE", "ENODEV"] as const)(
  "runs the command by name when the file the lookup found does not start with %s, where native searches differ",
  async (code) => {
    const { executable, path } = await radare2ExecutableFixture();
    const run = vi.fn(
      async (
        _command: string,
        args: readonly string[],
        _options?: FakeCommandOptions,
      ) => {
        if (args[0] === "-v")
          throw Object.assign(new Error(`spawn ${code}`), { code });
        return { stdout: "host-selected output", stderr: "" };
      },
    );
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: "radare2", PATH: dirname(executable) },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (!result.ok) throw result.error;
    // The probe ran the file the lookup found; the command ran by name, so
    // the host's search decides what answers.
    expect(run.mock.calls.map(([command]) => command)).toEqual([
      executable,
      "radare2",
    ]);
    expect(result.value.provider.version).toBeNull();
    // A limitation names the skipped file and its launch error.
    expect(
      result.value.limitations.some(
        (limitation) =>
          limitation.includes(executable) && limitation.includes(code),
      ),
    ).toBe(true);
  },
);

posix(
  "keeps the file the lookup found as a candidate when the command by name cannot launch either",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    // The found script does not start, and neither does the launch by name.
    const run = vi.fn(
      async (
        _command: string,
        _args: readonly string[],
        _options?: FakeCommandOptions,
      ): Promise<never> => {
        throw Object.assign(new Error("spawn ENOENT"), { code: "ENOENT" });
      },
    );
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: "radare2", PATH: dirname(executable) },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (result.ok) throw new Error("Expected the launch to fail");
    expect(run.mock.calls.map(([command]) => command)).toEqual([
      executable,
      "radare2",
    ]);
    expect(result.error.diagnostics).toMatchObject({
      provider_executable: "radare2",
      executable_lookup_candidate: executable,
      executable_lookup_code: "ENOENT",
      executable_lookup_candidate_sha256: await sha256Of(executable),
    });
    // No candidate is claimed as the file that ran.
    expect(result.error.diagnostics).not.toHaveProperty(
      "provider_executable_path",
    );
  },
);

posix.each(["ENOENT", "EACCES"] as const)(
  "keeps the resolved path and digest of a relative selection that does not start with %s",
  async (code) => {
    const { executable, path } = await radare2ExecutableFixture();
    // The selected script does not start, as when its interpreter is missing
    // or not executable; an explicit selection has no later candidate.
    const run = vi.fn(
      async (
        _command: string,
        _args: readonly string[],
        _options?: FakeCommandOptions,
      ): Promise<never> => {
        throw Object.assign(new Error(`spawn ${code}`), { code });
      },
    );
    const service = new TestReverseEngineeringService({
      run,
      lookup: (command, _directory, searchPath, bounds) =>
        lookupExecutable(
          command,
          () => dirname(executable),
          searchPath,
          bounds,
        ),
      environment: { REA_R2_COMMAND: "./radare2" },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (result.ok) throw new Error("Expected the launch to fail");
    expect(result.error.diagnostics).toMatchObject({
      provider_executable: "./radare2",
      provider_executable_path: executable,
      provider_executable_sha256: await sha256Of(executable),
      provider_identity: "assumed",
    });
    // The probe and the command both ran the resolved path.
    expect(run.mock.calls.map(([command]) => command)).toEqual([
      executable,
      executable,
    ]);
  },
);

posix.each([
  ["the host refuses to inspect", "stat"],
  ["lacks execute permission", "mode"],
  ["names by an absolute path too long to inspect", "length"],
] as const)(
  "keeps the resolved path of a relative selection that %s when its launch fails",
  async (_description, refusal) => {
    const { executable, path } = await radare2ExecutableFixture();
    if (refusal === "mode") await chmod(executable, 0o644);
    const run = vi.fn(
      async (
        _command: string,
        _args: readonly string[],
        _options?: FakeCommandOptions,
      ): Promise<never> => {
        throw Object.assign(new Error("spawn EACCES"), { code: "EACCES" });
      },
    );
    const service = new TestReverseEngineeringService({
      run,
      // The relative selection resolves in the fixture's directory, where
      // the host refuses to inspect it, it lacks execute permission, or its
      // absolute spelling exceeds the host's path limit.
      lookup: (command, _directory, searchPath, bounds) =>
        lookupExecutable(command, () => dirname(executable), searchPath, {
          ...bounds,
          stat: async (target) => {
            if (refusal === "stat" && target === executable)
              throw Object.assign(new Error("permission denied"), {
                code: "EACCES",
              });
            if (refusal === "length" && target === executable)
              throw Object.assign(new Error("name too long"), {
                code: "ENAMETOOLONG",
              });
            return stat(target);
          },
        }),
      environment: { REA_R2_COMMAND: "./radare2" },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (result.ok) throw new Error("Expected the launch to fail");
    expect(result.error.diagnostics).toMatchObject({
      provider_executable: "./radare2",
      provider_executable_path: executable,
      provider_identity: "assumed",
    });
    expect(run).toHaveBeenCalledTimes(1);
    // A path the host refused to inspect launches as resolved; one the
    // lookup did not accept launches as spelled, which a relative path can
    // where its absolute spelling is too long.
    expect(run.mock.calls[0]?.[0]).toBe(
      refusal === "stat" ? executable : "./radare2",
    );
  },
);

posix(
  "returns the caller's cancellation from the probe without starting the command",
  async () => {
    const { executable, path, digest } = await radare2ExecutableFixture();
    const caller = new AbortController();
    const reason = { caller: "stop during version probe" };
    const run = vi.fn(
      async (
        _command: string,
        args: readonly string[],
        _options?: FakeCommandOptions,
      ) => {
        expect(args).toEqual(["-v"]);
        caller.abort(reason);
        throw Object.assign(new Error("aborted"), { code: "ABORT_ERR" });
      },
    );
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const result = await service.executeRadare2Command(
      { path, command: "iI" },
      { signal: caller.signal },
    );
    if (result.ok) throw new Error("Expected cancellation");
    expect(result.error._tag).toBe("AnalysisCancelledError");
    expect(result.error.cause).toBe(reason);
    // The path and digest it probed survive the cancellation.
    expect(result.error.diagnostics).toMatchObject({
      phase: "version_probe",
      provider_executable_path: executable,
      provider_executable: executable,
      artifact_path: path,
      provider_executable_sha256: await digest(),
    });
    expect(run).toHaveBeenCalledOnce();
  },
);

posix(
  "retains a probe whose cleanup is incomplete until its owner stops",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    let stopped = false;
    const owner = {
      stop: async () =>
        stopped
          ? { status: "stopped" as const }
          : { status: "incomplete" as const, reason: "probe still running" },
    } as unknown as ProviderProcessSupervisor;
    const runOwned = vi.fn(
      async (request: { readonly arguments: readonly string[] }) => {
        if (request.arguments[0] === "-v")
          throw new OwnedCommandFailure(
            "process",
            "probe cleanup failed",
            providerSnapshot({
              stdout: { text: "", bytes: 0, observedBytes: 0 },
            }),
            "probe still running",
            undefined,
            ["pid:9"],
            owner,
          );
        return providerSnapshot();
      },
    );
    const service = new TestReverseEngineeringService({
      runOwned,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const failed = await service.executeRadare2Command({ path, command: "iI" });
    expect(failed).toMatchObject({
      ok: false,
      error: {
        _tag: "AnalysisOutputError",
        cleanup: { reason: "probe still running", resources: ["pid:9"] },
      },
    });
    expect(runOwned).toHaveBeenCalledOnce();

    const blocked = await service.executeRadare2Command({
      path,
      command: "iI",
    });
    expect(blocked.ok).toBe(false);
    expect(runOwned).toHaveBeenCalledOnce();

    stopped = true;
    expect(await service.retryCleanup()).toEqual({ ok: true, value: null });
    expect(failed.ok ? undefined : failed.error.cleanupIncomplete).toBe(false);
  },
);

const COMPILER_OUTPUT = {
  stdout: "",
  stderr: "swiftc: error: no such module",
  truncated: false,
  stdout_bytes: 0,
  stderr_bytes: 28,
  exit_code: 1,
  signal: null,
};

/** A failed helper build with a retained compiler, resolved by its owner. */
const retainedPreparationFailure = () => {
  const release = new AnalysisCleanupRelease();
  const cleanupFailure = release.bind(
    new AnalysisOutputError("darwin_helper", "helper compiler still running", {
      cleanup: {
        reason: "helper compiler still running",
        resources: ["pid:7"],
      },
    }),
  );
  const close = vi.fn(async () => {
    release.confirm();
  });
  return {
    close,
    failure: new DarwinProcessOwnershipInspectionError("helper build failed", {
      capturedOutput: COMPILER_OUTPUT,
      cleanupFailure,
      cleanupOwner: { close },
    }),
  };
};

posix(
  "ends the call and retries the helper's cleanup when probe preparation retains it",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    const { close, failure } = retainedPreparationFailure();
    const runOwned = vi.fn(async () => {
      throw failure;
    });
    const service = new TestReverseEngineeringService({
      runOwned,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const failed = await service.executeRadare2Command({ path, command: "iI" });
    if (failed.ok) throw new Error("Expected preparation failure");
    // The probe's preparation failure is the primary; its retained helper
    // cleanup joins the service's inspection scope.
    expect(primaryAnalysisError(failed.error)).toMatchObject({
      _tag: "AnalysisCapabilityUnavailableError",
      capturedOutput: { stderr: COMPILER_OUTPUT.stderr },
    });
    expect(failed.error).toMatchObject({
      cleanup: {
        reason: "helper compiler still running",
        resources: ["pid:7"],
      },
    });
    expect(runOwned).toHaveBeenCalledOnce();

    expect(await service.retryCleanup()).toEqual({ ok: true, value: null });
    expect(close).toHaveBeenCalledOnce();
    expect(failed.ok ? undefined : failed.error.cleanupIncomplete).toBe(false);
  },
);

posix.each(["EAGAIN", "EMFILE", "ENFILE", "ENOMEM"] as const)(
  "keeps host capacity during probe preparation (%s) a retryable resource constraint",
  async (code) => {
    const { executable, path } = await radare2ExecutableFixture();
    // The helper compiler could not start: the shared launch owner, not the
    // ownership repair, classifies that failure, as for the command.
    const service = new TestReverseEngineeringService({
      runOwned: async () => {
        throw new DarwinProcessOwnershipInspectionError("helper build failed", {
          cause: spawnFailure(code, "/usr/bin/cc"),
        });
      },
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const failed = await service.executeRadare2Command({ path, command: "iI" });
    if (failed.ok) throw new Error("Expected a capacity failure");
    expect(projectAnalysisError(failed.error)).toMatchObject({
      code: "resource_constraint",
      retryable: true,
      details: {
        resource: "capacity",
        diagnostics: { boundary: "host-capacity", system_code: code },
      },
    });
  },
);

posix(
  "keeps an interrupted preparation's output and helper cleanup",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    const { close, failure } = retainedPreparationFailure();
    const service = new TestReverseEngineeringService({
      runOwned: async () => {
        throw new OwnedCommandFailure(
          "timeout",
          "Command deadline elapsed during ownership preparation.",
          null,
          null,
          { cause: failure, preparationFailure: failure },
        );
      },
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const failed = await service.executeRadare2Command({ path, command: "iI" });
    if (failed.ok) throw new Error("Expected preparation timeout");
    expect(primaryAnalysisError(failed.error)).toMatchObject({
      _tag: "AnalysisTimeoutError",
      capturedOutput: { stderr: COMPILER_OUTPUT.stderr },
    });
    expect(failed.error).toMatchObject({
      cleanup: { reason: "helper compiler still running" },
    });
    expect(await service.retryCleanup()).toEqual({ ok: true, value: null });
    expect(close).toHaveBeenCalledOnce();
  },
);

posix(
  "reports a failed preparation's compiler output when no cleanup remains",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    const runOwned = vi.fn(async () => {
      throw new DarwinProcessOwnershipInspectionError("helper build failed", {
        capturedOutput: COMPILER_OUTPUT,
      });
    });
    const service = new TestReverseEngineeringService({
      runOwned,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    expect(
      await service.executeRadare2Command({ path, command: "iI" }),
    ).toMatchObject({
      ok: false,
      error: {
        _tag: "AnalysisCapabilityUnavailableError",
        capturedOutput: COMPILER_OUTPUT,
      },
    });
  },
);

posix(
  "keeps a probe's timeout as the failure when its cleanup is also incomplete",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    let stopped = false;
    const owner = {
      stop: async () =>
        stopped
          ? { status: "stopped" as const }
          : { status: "incomplete" as const, reason: "probe still running" },
    } as unknown as ProviderProcessSupervisor;
    const runOwned = vi.fn(
      async (request: { readonly arguments: readonly string[] }) => {
        if (request.arguments[0] === "-v")
          throw new OwnedCommandFailure(
            "timeout",
            "Command deadline elapsed.",
            providerSnapshot({
              stdout: { text: "", bytes: 0, observedBytes: 0 },
              exitCode: null,
              signal: "SIGTERM",
            }),
            "probe still running",
            undefined,
            ["pid:9"],
            owner,
          );
        return providerSnapshot();
      },
    );
    const service = new TestReverseEngineeringService({
      runOwned,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const failed = await service.executeRadare2Command({ path, command: "iI" });
    expect(failed).toMatchObject({
      ok: false,
      error: {
        _tag: "AnalysisTimeoutError",
        cleanup: { reason: "probe still running", resources: ["pid:9"] },
        diagnostics: { phase: "version_probe" },
      },
    });
    expect(failed.ok ? undefined : failed.error.cleanupIncomplete).toBe(true);
    expect(runOwned).toHaveBeenCalledOnce();

    stopped = true;
    expect(await service.retryCleanup()).toEqual({ ok: true, value: null });
    expect(failed.ok ? undefined : failed.error.cleanupIncomplete).toBe(false);
  },
);

posix(
  "reports no exit status in a probe's captured output when that output was not fully collected",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    let stopped = false;
    const owner = {
      stop: async () =>
        stopped
          ? { status: "stopped" as const }
          : { status: "incomplete" as const, reason: "probe still running" },
    } as unknown as ProviderProcessSupervisor;
    const runOwned = vi.fn(
      async (request: { readonly arguments: readonly string[] }) => {
        if (request.arguments[0] !== "-v") return providerSnapshot();
        // The probe exits 0, but neither its output nor its cleanup completes.
        throw new OwnedCommandFailure(
          "process",
          "probe output and cleanup failed",
          providerSnapshot({
            stdout: { text: "", bytes: 0, observedBytes: 0 },
          }),
          "probe still running",
          { collectionFailure: true },
          ["pid:9"],
          owner,
        );
      },
    );
    const service = new TestReverseEngineeringService({
      runOwned,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (result.ok) throw new Error("Expected the probe's cleanup to end it");
    expect(result.error._tag).toBe("AnalysisOutputError");
    expect(result.error.capturedOutput).toMatchObject({ exit_code: null });
    stopped = true;
    expect(await service.retryCleanup()).toEqual({ ok: true, value: null });
  },
);

posix.each(["deadline", "cancellation"] as const)(
  "ends the call without running anything when hashing the executable meets its %s, keeping the path found",
  async (interruption) => {
    const { executable, path } = await radare2ExecutableFixture();
    const digestStarted = gate();
    const release = gate();
    let stalled: Promise<unknown> | undefined;
    const run = versionProbeRunner(() => "radare2 0.9.1 @ linux-x86-64");
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: "radare2", PATH: dirname(executable) },
      // Only the executable's digest stalls, past the call's deadline.
      stat: (target) => {
        if (target !== executable) return stat(target);
        digestStarted.open();
        const check = release.opened.then(() => stat(target));
        stalled = check;
        return check;
      },
    });
    const caller = new AbortController();
    const pending: Promise<unknown>[] = [];
    try {
      const call = service.executeRadare2Command(
        {
          path,
          command: "iI",
          ...(interruption === "deadline" ? { command_timeout_ms: 50 } : {}),
        },
        { signal: caller.signal },
      );
      pending.push(call);
      await awaitAcknowledgement(
        digestStarted.opened,
        call,
        "executable digest",
      );
      if (interruption === "cancellation") caller.abort("stop the digest");
      const result = await within(call, "interrupted digest");
      if (result.ok) throw new Error("Expected the digest to end the call");
      expect(result.error._tag).toBe(
        interruption === "deadline"
          ? "AnalysisTimeoutError"
          : "AnalysisCancelledError",
      );
      if (interruption === "cancellation")
        expect(result.error.cause).toBe("stop the digest");
      expect(result.error.diagnostics).toEqual({
        phase: "executable_digest",
        provider_executable_path: executable,
        provider_executable: "radare2",
        artifact_path: path,
        artifact_sha256: await sha256Of(path),
      });
      expect(run).not.toHaveBeenCalled();
    } finally {
      release.open();
      caller.abort("test cleanup");
      // The service holds the stalled stat until it returns.
      await Promise.allSettled([...pending, stalled]);
      await new Promise((resolve) => setImmediate(resolve));
      await service.close();
    }
  },
);

posix(
  "runs the path it found, without searching PATH again, when the executable cannot be read for hashing",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    const run = versionProbeRunner(() => "radare2 0.9.1 @ linux-x86-64");
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: "radare2", PATH: dirname(executable) },
      // As for an executable that can be run but not read (mode 0111).
      digest: async (target, ...rest) =>
        target === executable
          ? Promise.reject(
              Object.assign(new Error("permission denied"), { code: "EACCES" }),
            )
          : digestFile(target, ...rest),
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (!result.ok) throw result.error;
    expect(run.mock.calls.map(([command]) => command)).toEqual([executable]);
    expect(result.value.provider.version).toBeNull();
    expect(result.value.parameters).toMatchObject({
      provider_executable_path: executable,
      provider_identity: "assumed",
    });
    expect(result.value.parameters).not.toHaveProperty(
      "provider_executable_sha256",
    );
    expect(result.value.limitations).toContain(
      "The executable implementation, version and supported formats are unknown because the executable could not be read (EACCES).",
    );
    // Without a digest or banner there is no timing to qualify.
    expect(result.value.limitations).not.toContain(
      EXECUTABLE_OBSERVATION_TIMING,
    );
  },
);

posix.each([
  ["ASCII", "x"],
  ["astral", "\u{1F600}"],
] as const)(
  "keeps at most 2,048 UTF-8 bytes of a banner of %s characters, cut between code points, and identifies nothing from it",
  async (_kind, filler) => {
    const { executable, path } = await radare2ExecutableFixture();
    const prefix = "radare2 6.2.7 +0 abi:208 @ linux-x86-64 ";
    const kept = Math.floor(
      (2048 - Buffer.byteLength(prefix)) / Buffer.byteLength(filler),
    );
    const run = versionProbeRunner(() => prefix + filler.repeat(5_000));
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (!result.ok) throw result.error;
    expect(result.value.provider.version).toBeNull();
    expect(result.value.parameters).toMatchObject({
      provider_version_banner: prefix + filler.repeat(kept),
      provider_version_banner_truncated: true,
      provider_identity: "assumed",
      provider_version_probe: { exit_code: 0, output_truncated: true },
    });
  },
);

posix(
  "probes within the call's output allowance and identifies nothing from output that allowance cut",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    // A banner that would identify the tool, cut by the call's allowance.
    const run = vi.fn(
      async (
        _command: string,
        args: readonly string[],
        _options?: FakeCommandOptions,
      ) =>
        args[0] === "-v"
          ? {
              stdout: "radare2 0.9.1 @ linux-x86-64",
              stderr: "",
              outputTruncated: true,
            }
          : { stdout: "command output", stderr: "" },
    );
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const result = await service.executeRadare2Command({
      path,
      command: "iI",
      max_output_bytes: 26,
    });
    if (!result.ok) throw result.error;
    expect(run.mock.calls.map(([, , options]) => options?.maxBuffer)).toEqual([
      26, 26,
    ]);
    expect(result.value.provider.version).toBeNull();
    expect(result.value.parameters).toMatchObject({
      provider_version_banner_truncated: false,
      provider_identity: "assumed",
      provider_version_probe: { exit_code: 0, output_truncated: true },
    });
  },
);

posix.each([
  ["beyond the budget", " ".repeat(2_049), true],
  ["within the budget", "  ", false],
] as const)(
  "bounds a banner's leading whitespace %s as printed before identifying the tool",
  async (_case, padding, truncated) => {
    const { executable, path } = await radare2ExecutableFixture();
    const line = `${padding}radare2 0.9.1 @ linux-x86-64  `;
    const run = versionProbeRunner(() => `${line}\n`);
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (!result.ok) throw result.error;
    expect(result.value.provider.version).toBe(truncated ? null : "0.9.1");
    expect(result.value.parameters).toMatchObject({
      provider_version_banner: truncated ? " ".repeat(2_048) : line,
      provider_version_banner_truncated: truncated,
      provider_identity: truncated ? "assumed" : "banner",
    });
  },
);

posix(
  "cuts a failed probe's diagnostic streams within 2,048 UTF-8 bytes, between code points",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    const astral = "\u{1F600}";
    const run = vi.fn(
      async (
        _command: string,
        args: readonly string[],
        _options?: FakeCommandOptions,
      ) => {
        if (args[0] === "-v")
          throw Object.assign(new Error("probe exited"), {
            code: 2,
            signal: null,
            stdout: astral.repeat(1_000),
            stderr: `a${astral.repeat(1_000)}`,
          });
        return { stdout: "command output", stderr: "" };
      },
    );
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (!result.ok) throw result.error;
    // 512 four-byte characters fill the budget; after "a", only 511 fit.
    expect(result.value.parameters.provider_version_probe).toMatchObject({
      stdout: astral.repeat(512),
      stderr: `a${astral.repeat(511)}`,
      output_truncated: true,
    });
  },
);
posix(
  "leaves the version unknown when the banner is not valid UTF-8",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    const run = vi.fn(
      async (
        _command: string,
        args: readonly string[],
        _options?: FakeCommandOptions,
      ) =>
        args[0] === "-v"
          ? {
              stdout: "radare2 0.9.� @ linux-x86-64",
              stderr: "warning �",
              stdoutInvalidUtf8: true,
              stderrInvalidUtf8: true,
            }
          : { stdout: "command output", stderr: "" },
    );
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (!result.ok) throw result.error;
    expect(result.value.provider).toEqual({
      id: "radare2",
      name: "Radare2",
      version: null,
    });
    expect(result.value.parameters).not.toHaveProperty(
      "provider_version_banner",
    );
    expect(result.value.parameters.provider_version_probe).toMatchObject({
      exit_code: 0,
      stdout_invalid_utf8: true,
      stderr_invalid_utf8: true,
    });
    expect(result.value.limitations).toEqual(
      expect.arrayContaining([
        expect.stringContaining(VERSION_PROBE_FAILURE_REASONS.undecodable),
      ]),
    );
    expect(result.value.normalized_result).toMatchObject({
      stdout: "command output",
    });
  },
);

posix(
  "leaves the version unknown when only the probe's stderr is not valid UTF-8",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    const run = vi.fn(
      async (
        _command: string,
        args: readonly string[],
        _options?: FakeCommandOptions,
      ) =>
        args[0] === "-v"
          ? {
              stdout: "radare2 0.9.1 @ linux-x86-64",
              stderr: "warning \ufffd",
              stderrInvalidUtf8: true,
            }
          : { stdout: "command output", stderr: "" },
    );
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (!result.ok) throw result.error;
    expect(result.value.provider.version).toBeNull();
    expect(result.value.parameters).not.toHaveProperty(
      "provider_version_banner",
    );
    expect(result.value.parameters.provider_version_probe).toMatchObject({
      exit_code: 0,
      stdout: "radare2 0.9.1 @ linux-x86-64",
      stderr: "warning \ufffd",
      stdout_invalid_utf8: false,
      stderr_invalid_utf8: true,
    });
  },
);

posix(
  "reports no exit status for a probe whose output was not fully collected",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    const bannerOutput = {
      stdout: {
        text: "radare2 0.9.1 @ linux-x86-64",
        bytes: 26,
        observedBytes: 26,
      },
    };
    const runOwned = vi.fn(
      async (request: { readonly arguments: readonly string[] }) => {
        if (request.arguments[0] !== "-v") return providerSnapshot();
        // The probe exits 0, but its output was not fully collected.
        throw new OwnedCommandFailure(
          "process",
          "Provider output collection failed.",
          providerSnapshot(bannerOutput),
          null,
          { collectionFailure: true },
        );
      },
    );
    const service = new TestReverseEngineeringService({
      runOwned,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const first = await service.executeRadare2Command({ path, command: "iI" });
    if (!first.ok) throw first.error;
    expect(first.value.provider.version).toBeNull();
    expect(first.value.parameters.provider_version_probe).toMatchObject({
      exit_code: null,
      completion_status: "unknown",
    });
  },
);

posix.each([
  ["failed", { stdout: true, stderr: false }],
  ["timed-out", { stdout: false, stderr: true }],
] as const)(
  "flags output that is not valid UTF-8 in a %s probe's diagnostics",
  async (outcome, invalid) => {
    const { executable, path } = await radare2ExecutableFixture();
    const output = {
      stdout: {
        text: "radare2 \uFFFD",
        bytes: 7,
        observedBytes: 7,
        ...(invalid.stdout ? { invalidUtf8: true as const } : {}),
      },
      stderr: {
        text: "warning \uFFFD",
        bytes: 9,
        observedBytes: 9,
        ...(invalid.stderr ? { invalidUtf8: true as const } : {}),
      },
    };
    const runOwned = vi.fn(
      async (request: { readonly arguments: readonly string[] }) => {
        if (request.arguments[0] !== "-v") return providerSnapshot();
        if (outcome === "timed-out")
          throw new OwnedCommandFailure(
            "timeout",
            "Command deadline elapsed.",
            providerSnapshot({ ...output, exitCode: null, signal: "SIGTERM" }),
          );
        return providerSnapshot({ ...output, exitCode: 2 });
      },
    );
    const service = new TestReverseEngineeringService({
      runOwned,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (!result.ok) throw result.error;
    expect(result.value.provider.version).toBeNull();
    expect(result.value.parameters.provider_version_probe).toMatchObject({
      exit_code: outcome === "failed" ? 2 : null,
      error_code: outcome === "timed-out" ? "ETIMEDOUT" : null,
      completion_status: outcome === "failed" ? "complete" : "unknown",
      stdout_invalid_utf8: invalid.stdout,
      stderr_invalid_utf8: invalid.stderr,
    });
  },
);

posix.each(["cancelled", "cleanup-incomplete"] as const)(
  "keeps invalid UTF-8 flags in a %s probe's captured output",
  async (outcome) => {
    const { executable, path } = await radare2ExecutableFixture();
    const caller = new AbortController();
    let stopped = false;
    const owner = {
      stop: async () =>
        stopped
          ? { status: "stopped" as const }
          : { status: "incomplete" as const, reason: "probe still running" },
    } as unknown as ProviderProcessSupervisor;
    const snapshot = providerSnapshot({
      exitCode: null,
      signal: "SIGTERM",
      stdout: {
        text: "radare2 �",
        bytes: 7,
        observedBytes: 7,
        invalidUtf8: true,
      },
      stderr: {
        text: "warning �",
        bytes: 9,
        observedBytes: 9,
        invalidUtf8: true,
      },
    });
    const runOwned = vi.fn(
      async (request: { readonly arguments: readonly string[] }) => {
        if (request.arguments[0] !== "-v") return providerSnapshot();
        if (outcome === "cancelled") {
          caller.abort("stop the probe");
          throw new OwnedCommandFailure(
            "cancelled",
            "Command cancelled.",
            snapshot,
            null,
            { cancellation: { reason: "stop the probe" } },
          );
        }
        throw new OwnedCommandFailure(
          "process",
          "probe cleanup failed",
          snapshot,
          "probe still running",
          undefined,
          ["pid:9"],
          owner,
        );
      },
    );
    const service = new TestReverseEngineeringService({
      runOwned,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const result = await service.executeRadare2Command(
      { path, command: "iI" },
      { signal: caller.signal },
    );
    if (result.ok) throw new Error("Expected the probe to end the call");
    expect(result.error._tag).toBe(
      outcome === "cancelled"
        ? "AnalysisCancelledError"
        : "AnalysisOutputError",
    );
    expect(result.error.capturedOutput).toMatchObject({
      stdout_invalid_utf8: true,
      stderr_invalid_utf8: true,
    });
    stopped = true;
    expect(await service.retryCleanup()).toEqual({ ok: true, value: null });
  },
);

posix(
  "identifies the tool a launcher runs on each call, though the launcher's digest stays the same",
  async () => {
    const { executable, path, digest } = await radare2ExecutableFixture();
    // A version-manager shim: the same file delegates to whichever tool is selected.
    const banners = [
      "radare2 0.9.1 @ linux-x86-64",
      "radare2 0.8.1 @ linux-x86-64",
    ];
    const run = versionProbeRunner(
      () => banners[versionProbeCount(run) - 1] ?? "unexpected probe",
    );
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const versions: (string | null)[] = [];
    const digests: unknown[] = [];
    for (const command of ["iI", "iS"]) {
      const result = await service.executeRadare2Command({ path, command });
      if (!result.ok) throw result.error;
      versions.push(result.value.provider.version);
      digests.push(result.value.parameters.provider_executable_sha256);
    }
    expect(versions).toEqual(["0.9.1", "0.8.1"]);
    expect(digests).toEqual([await digest(), await digest()]);
  },
);

posix.each([
  [
    "an empty first line",
    "\nradare2 0.9.1 @ linux-x86-64\n",
    "warning: the banner moved to the second line\n",
    "",
  ],
  [
    "a Usage: banner",
    "Usage: radare2 [-ACdfLMnNqStuvwzX]\n -v  show version information\n",
    "",
    "Usage: radare2 [-ACdfLMnNqStuvwzX]",
  ],
] as const)(
  "keeps the probe's diagnostics beside %s that identifies no tool",
  async (_case, stdout, stderr, banner) => {
    const { executable, path } = await radare2ExecutableFixture();
    const run = vi.fn(
      async (
        _command: string,
        args: readonly string[],
        _options?: FakeCommandOptions,
      ) =>
        args[0] === "-v"
          ? { stdout, stderr }
          : { stdout: "command output", stderr: "" },
    );
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (!result.ok) throw result.error;
    expect(result.value.provider.version).toBeNull();
    expect(result.value.parameters).toMatchObject({
      provider_identity: "assumed",
      provider_version_banner: banner,
      provider_version_probe: {
        exit_code: 0,
        stdout,
        stderr,
        output_truncated: false,
      },
    });
  },
);

posix(
  "reports no version from a banner cut inside its version token",
  async () => {
    const { executable, path } = await radare2ExecutableFixture();
    // The version token runs past the 2,048-byte cut.
    const line = `radare2 ${"1".repeat(3_000)} @ linux-x86-64`;
    const run = versionProbeRunner(() => line);
    const service = new TestReverseEngineeringService({
      run,
      lookup: lookupExecutable,
      environment: { REA_R2_COMMAND: executable },
    });
    const result = await service.executeRadare2Command({ path, command: "iI" });
    if (!result.ok) throw result.error;
    expect(result.value.provider).toEqual({
      id: "radare2",
      name: "Radare2",
      version: null,
    });
    expect(result.value.parameters).toMatchObject({
      provider_version_banner: line.slice(0, 2_048),
      provider_version_banner_truncated: true,
      provider_identity: "assumed",
      provider_version_probe: { exit_code: 0, output_truncated: true },
    });
  },
);
