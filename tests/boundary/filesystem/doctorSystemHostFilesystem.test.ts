import { access, mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";

import { expect, it } from "vitest";

import { commandOutput } from "../../fixtures/commandOutput.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { systemDoctorHost } from "../../../src/application/Doctor.js";
import { AnalysisCancelledError } from "../../../src/domain/analysisErrorCore.js";
import { ExecFileOutputCancelledError } from "../../../src/process/ExecFileOutput.js";

it.each(["macosVersion", "installationLaunchers"] as const)(
  "preserves cancellation through the %s fallback",
  async (operation) => {
    const reason = { request: "stop diagnostics" };
    const host = systemDoctorHost({
      platform: "linux",
      environment: {},
      execFileOutput: async () => {
        throw new ExecFileOutputCancelledError(reason);
      },
    });
    try {
      await expect(host[operation]?.()).rejects.toMatchObject({
        _tag: "AnalysisCancelledError",
        cause: reason,
      });
    } finally {
      await host.close?.();
    }
  },
);

it.each(["complete", "failed"] as const)(
  "retains a %s probe's outcome when cancellation arrives at completion",
  async (outcome) => {
    const controller = new AbortController();
    const reason = { request: "late cancellation" };
    const host = systemDoctorHost({
      signal: controller.signal,
      environment: {},
      execFileOutput: async () => {
        controller.abort(reason);
        if (outcome === "failed")
          throw Object.assign(new Error("probe timed out"), {
            code: "ETIMEDOUT",
          });
        return {
          stdout: "observed",
          stderr: "warning",
          stdoutBytes: 8,
          stderrBytes: 7,
        };
      },
    });
    try {
      const pending = host.installationLaunchers?.();
      if (outcome === "failed") await expect(pending).resolves.toEqual([]);
      else
        await expect(pending).rejects.toMatchObject({
          _tag: "AnalysisCancelledError",
          cause: reason,
          capturedOutput: {
            stdout: "observed",
            stderr: "warning",
            stdout_bytes: 8,
            stderr_bytes: 7,
            exit_code: 0,
          },
        });
    } finally {
      await host.close?.();
    }
  },
);

it.skipIf(process.platform === "win32").each(["abort", "close"] as const)(
  "%s joins an active diagnostic probe's exit and preserves cancellation",
  async (action) => {
    const home = await createTestTempDirectory("rea-doctor-probe-stop-");
    const started = join(home, "started");
    const cleaned = join(home, "cleaned");
    await writeFile(
      join(home, "which"),
      `#!${process.execPath}
const fs = require("node:fs");
const timer = setTimeout(() => process.exit(91), 8000);
process.on("SIGTERM", () => {
  clearTimeout(timer);
  setTimeout(() => { fs.writeFileSync(${JSON.stringify(cleaned)}, "cleaned"); process.exit(0); }, 50);
});
fs.writeFileSync(${JSON.stringify(started)}, "ready");
`,
      { mode: 0o700 },
    );
    const controller = new AbortController();
    const reason = { request: "cancel running probe" };
    const host = systemDoctorHost({
      environment: { HOME: home, PATH: home },
      signal: controller.signal,
    });
    const pending = host.installationLaunchers!().then(
      (value) => value,
      (cause: unknown) => cause,
    );
    try {
      await expect.poll(async () => readFile(started, "utf8")).toBe("ready");
      if (action === "abort") controller.abort(reason);
      else await host.close?.();
      const failure = await pending;
      expect(failure).toBeInstanceOf(AnalysisCancelledError);
      if (action === "abort") expect((failure as Error).cause).toBe(reason);
      expect(await readFile(cleaned, "utf8")).toBe("cleaned");
    } finally {
      controller.abort(reason);
      await pending;
      await host.close?.();
    }
  },
);

it.skipIf(process.platform === "win32")(
  "does not launch a diagnostic for an already cancelled request",
  async () => {
    const home = await createTestTempDirectory("rea-doctor-pre-abort-");
    const marker = join(home, "launched");
    await writeFile(
      join(home, "which"),
      `#!${process.execPath}\nrequire("node:fs").writeFileSync(${JSON.stringify(marker)}, "launched");\n`,
      { mode: 0o700 },
    );
    const controller = new AbortController();
    const reason = { request: "already cancelled" };
    controller.abort(reason);
    const host = systemDoctorHost({
      environment: { HOME: home, PATH: home },
      signal: controller.signal,
    });
    try {
      await expect(host.installationLaunchers?.()).rejects.toMatchObject({
        _tag: "AnalysisCancelledError",
        cause: reason,
      });
      await expect(access(marker)).rejects.toMatchObject({ code: "ENOENT" });
    } finally {
      await host.close?.();
    }
  },
);

it("groups the Windows npm shims `where` lists under one installation", async () => {
  const npm = "C:\\Users\\user\\AppData\\Roaming\\npm";
  const other = "D:\\tools\\rea";
  const listed = [
    `${npm}\\rea`,
    `${npm}\\rea.cmd`,
    `${npm}\\REA.ps1`,
    `${other}\\rea.cmd`,
  ];
  const host = systemDoctorHost({
    platform: "win32",
    architecture: "x64",
    environment: { PATH: "C:\\Windows" },
    execFileOutput: async (command) => {
      if (command !== "where")
        throw new Error(`Unexpected diagnostic command: ${command}`);
      const stdout = `${listed.join("\r\n")}\r\n`;
      return commandOutput(stdout);
    },
  });
  const launchers = (await host.installationLaunchers?.()) ?? [];
  // Every listed launcher stays visible; identity groups them by directory.
  expect(launchers.map(({ path }) => path)).toEqual(listed);
  expect(new Set(launchers.map(({ installation }) => installation)).size).toBe(
    2,
  );
});

it.skipIf(process.platform === "win32")(
  "resolves POSIX launchers that reach one package through symlinks",
  async () => {
    const root = await createTestTempDirectory("rea-doctor-launchers-");
    const scripts = join(root, "lib/node_modules/r2rea/scripts");
    await mkdir(scripts, { recursive: true });
    await writeFile(join(scripts, "rea.mjs"), "", { mode: 0o755 });
    const launchers = [join(root, "bin/rea"), join(root, "home/bin/rea")];
    for (const launcher of launchers) {
      await mkdir(dirname(launcher), { recursive: true });
      await symlink(join(scripts, "rea.mjs"), launcher);
    }
    const host = systemDoctorHost({
      platform: "linux",
      architecture: "x64",
      environment: { PATH: "/selected/bin" },
      execFileOutput: async () => {
        const stdout = `${launchers.join("\n")}\n`;
        return commandOutput(stdout);
      },
    });
    const resolved = (await host.installationLaunchers?.()) ?? [];
    expect(resolved.map(({ path }) => path)).toEqual(launchers);
    expect(new Set(resolved.map(({ installation }) => installation)).size).toBe(
      1,
    );
  },
);
