import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, it as test, vi } from "vitest";
import { withVerifierCleanup } from "../scripts/lib/verifier-cleanup.mjs";
import { awaitAcknowledgement } from "../tests/fixtures/lifecycleAcknowledgement.js";

import {
  createSystemDoctorHost,
  selectedProviderSettings,
  settingAffectsProbe,
} from "./doctorRuntime.js";
import { createTestTempDirectory } from "../tests/fixtures/temporaryDirectory.js";
import { err } from "./domain/result.js";
import { AnalysisCancelledError } from "./domain/analysisErrorCore.js";
import { waitForAbortable } from "./process/AbortablePromise.js";
import * as commands from "./process/ExecFileOutput.js";
import { CURRENT_ENTRYPOINT_PATH } from "./process/CurrentEntrypointPath.js";
import * as configurationFiles from "./application/ClientConfigurationFiles.js";
import { RegularFileCleanupFailure } from "./filesystem/OwnedRegularFile.js";

test("cancels Mastra Code's Git lookup and waits for the command to settle", async () => {
  const home = await createTestTempDirectory("rea-doctor-mastra-cancellation-");
  const controller = new AbortController();
  const reason = new Error("cancel client registration discovery");
  let enter!: () => void;
  const entered = new Promise<void>((resolve) => {
    enter = resolve;
  });
  let stop!: () => void;
  const stopping = new Promise<void>((resolve) => {
    stop = resolve;
  });
  let release!: () => void;
  const commandClosed = new Promise<void>((resolve) => {
    release = resolve;
  });
  const git = vi
    .spyOn(commands, "execFileBytes")
    .mockImplementation(async (_command, _args, options) => {
      const signal = options?.signal;
      enter();
      await waitForAbortable(commandClosed, signal);
      if (signal?.aborted) {
        stop();
        await commandClosed;
        throw new commands.ExecFileOutputCancelledError(signal.reason);
      }
      return { stdout: Buffer.from(`${home}\n`), stderr: Buffer.alloc(0) };
    });
  const host = createSystemDoctorHost(
    { HOME: home, USERPROFILE: home },
    controller.signal,
  );
  let settled = false;
  const pending = host.clientRegistrations!(["mastracode"])
    .then(
      () => undefined,
      (error: unknown) => error,
    )
    .finally(() => {
      settled = true;
    });
  await withVerifierCleanup(async () => {
    await awaitAcknowledgement(entered, pending, "Mastra Code Git query");
    controller.abort(reason);
    expect(git.mock.calls[0]?.[2]?.signal?.reason).toBe(reason);
    await awaitAcknowledgement(stopping, pending, "Mastra Code Git shutdown");
    expect(settled).toBe(false);
    release();
    const cancellation = await pending;
    expect(cancellation).toBeInstanceOf(AnalysisCancelledError);
    expect(cancellation).toHaveProperty("cause", reason);
  }, [
    release,
    async () => {
      await pending;
    },
    async () => {
      await host.close?.();
    },
    () => git.mockRestore(),
  ]);
});

const dshRegistrationHeader = [
  "- insert:",
  "    - id: r2rea-mcp",
  '      name: "@deepseek-ai/dsh-mcp-client"',
  "      config:",
  "        serverName: r2rea",
  "        transport: stdio",
  "        command: r2rea",
  "        args: [mcp]",
  "        env:",
] as const;

const opencodeRegistration = (
  home: string,
  environment: Readonly<Record<string, string>>,
): Promise<void> => {
  const directory = join(home, ".config/opencode");
  return mkdir(directory, { recursive: true }).then(() =>
    writeFile(
      join(directory, "opencode.json"),
      JSON.stringify({
        mcp: {
          r2rea: {
            type: "local",
            command: [process.execPath, CURRENT_ENTRYPOINT_PATH, "mcp"],
            enabled: true,
            environment,
          },
        },
      }),
    ),
  );
};

test("probes the selected client's registration environment instead of the terminal's", async () => {
  const home = await createTestTempDirectory("rea-opencode-doctor-env-");
  await opencodeRegistration(home, {
    REA_R2_COMMAND: "/opt/radare2",
  });
  const host = createSystemDoctorHost({ HOME: home });
  try {
    const inspections = await host.providerInspections?.(["opencode"]);
    expect(inspections?.find(({ id }) => id === "radare2")?.configured).toBe(
      true,
    );
  } finally {
    await host.close?.();
  }
});

test.each(["native", "legacy user alias"] as const)(
  "reports %s project provider settings without admitting them for probes",
  async (layout) => {
    const home = await createTestTempDirectory("rea-doctor-project-settings-");
    const project = join(home, "project");
    const direct = join(project, "opencode.json");
    await mkdir(project);
    const launcher = {
      type: "local",
      command: [process.execPath, CURRENT_ENTRYPOINT_PATH, "mcp"],
    };
    const setting = {
      REA_R2_COMMAND: join(project, "unavailable-provider"),
    };
    if (layout === "legacy user alias") {
      await writeFile(direct, JSON.stringify({ mcp: { r2rea: launcher } }));
      await writeFile(
        join(home, "opencode.json"),
        JSON.stringify({
          mcp: { r2rea: { ...launcher, environment: setting } },
        }),
      );
    } else {
      await writeFile(
        direct,
        JSON.stringify({
          mcp: { servers: { r2rea: { ...launcher, environment: setting } } },
        }),
      );
    }
    const cwd = vi.spyOn(process, "cwd").mockReturnValue(project);
    const host = createSystemDoctorHost({
      HOME: home,
      USERPROFILE: home,
      ...(layout === "legacy user alias" ? { OPENCODE_CONFIG: direct } : {}),
    });
    try {
      const inspections = await host.providerInspections?.(["opencode"]);
      expect(inspections?.find(({ id }) => id === "radare2")).toMatchObject({
        configured: null,
        available: null,
        registrationEnvironment: {},
        checks: [
          expect.objectContaining({
            classification: "unknown",
            code: "project_provider_settings_unapproved",
          }),
        ],
      });
    } finally {
      cwd.mockRestore();
      await host.close?.();
    }
  },
);

test("keeps reading this terminal when no client is selected", async () => {
  const home = await createTestTempDirectory("rea-opencode-doctor-ambient-");
  await opencodeRegistration(home, { REA_R2_COMMAND: "/opt/radare2" });
  const host = createSystemDoctorHost({ HOME: home });
  try {
    const inspections = await host.providerInspections?.([]);
    expect(inspections?.find(({ id }) => id === "radare2")?.configured).toBe(
      false,
    );
  } finally {
    await host.close?.();
  }
});

test("keeps a selected client without a registration on the setup's settings", async () => {
  const home = await createTestTempDirectory(
    "rea-opencode-doctor-unregistered-",
  );
  const host = createSystemDoctorHost({
    HOME: home,
    REA_R2_COMMAND: "/opt/radare2",
  });
  try {
    const inspections = await host.providerInspections?.(["opencode"]);
    expect(inspections?.find(({ id }) => id === "radare2")?.configured).toBe(
      true,
    );
  } finally {
    await host.close?.();
  }
});

test("decides whether an unresolved setting is one the probe actually reads", () => {
  expect(
    settingAffectsProbe(
      "radare2",
      "PATH",
      { REA_R2_COMMAND: "/opt/radare2" },
      "linux",
    ),
  ).toBe(false);
  expect(settingAffectsProbe("radare2", "PATH", {}, "linux")).toBe(true);
  expect(settingAffectsProbe("radare2", "PATHEXT", {}, "linux")).toBe(false);
  expect(settingAffectsProbe("radare2", "PATHEXT", {}, "win32")).toBe(true);
});

test("lets a selected client keep the terminal settings its registration omits", async () => {
  const home = await createTestTempDirectory("rea-opencode-doctor-overlay-");
  await opencodeRegistration(home, { PATH: "/opt/bin" });
  const host = createSystemDoctorHost({
    HOME: home,
    REA_R2_COMMAND: "/opt/radare2",
  });
  try {
    const inspections = await host.providerInspections?.(["opencode"]);
    expect(inspections?.find(({ id }) => id === "radare2")?.configured).toBe(
      true,
    );
  } finally {
    await host.close?.();
  }
});

test("does not fill a registration's unresolvable expression from the terminal", async () => {
  const home = await createTestTempDirectory("rea-dsh-doctor-expression-");
  // Harness keeps a Cordis expression in the patch, so this process cannot
  // know what the client passes on; the terminal is not that value.
  await mkdir(join(home, ".dsh"), { recursive: true });
  await writeFile(
    join(home, ".dsh/cordis.patch.yml"),
    [
      ...dshRegistrationHeader,
      "          REA_R2_COMMAND: !!js caller.radare2",
      "",
    ].join("\n"),
    { flag: "w" },
  );
  const host = createSystemDoctorHost({
    HOME: home,
    REA_R2_COMMAND: "/opt/radare2",
  });
  try {
    const inspections = await host.providerInspections?.(["dsh"]);
    expect(inspections?.find(({ id }) => id === "radare2")).toMatchObject({
      configured: null,
      available: null,
      checks: [expect.objectContaining({ classification: "unknown" })],
    });
  } finally {
    await host.close?.();
  }
});

test("keeps a Qwen registration's variable expression out of the probe", async () => {
  const home = await createTestTempDirectory("rea-qwen-doctor-expression-");
  // Qwen expands $VAR and ${VAR} from the environment it runs with, so a
  // recorded ${PATH} is not the terminal PATH this process sees.
  await mkdir(join(home, ".qwen"), { recursive: true });
  await writeFile(
    join(home, ".qwen/settings.json"),
    JSON.stringify({
      mcpServers: {
        r2rea: {
          command: "r2rea",
          args: ["mcp"],
          env: { PATH: "${PATH}:/opt/r2/bin" },
        },
      },
    }),
    { flag: "w" },
  );
  const host = createSystemDoctorHost({
    HOME: home,
    PATH: "/usr/bin:/bin",
  });
  try {
    const inspections = await host.providerInspections?.(["qwen_code"]);
    expect(inspections?.find(({ id }) => id === "radare2")?.checks).toEqual([
      expect.objectContaining({
        code: "registration_environment_unknown",
        classification: "unknown",
        detail: expect.stringContaining("PATH"),
      }),
    ]);
  } finally {
    await host.close?.();
  }
});

test.each([["win32"], ["linux"]] as const)(
  "folds a registration's spelling into the names a provider check reads: platform=%s",
  (platform) => {
    const settings = selectedProviderSettings(
      {
        environment: {
          rea_r2_command: "/opt/radare2",
          path: "/opt/bin",
        },
        unresolved: new Set(["pathext"]),
      },
      {
        REA_R2_COMMAND: "/terminal/radare2",
        PATH: "/terminal/bin",
        PATHEXT: "60000",
        OTHER: "kept",
      },
      platform,
    );
    if (platform === "win32") {
      expect(settings).toEqual({
        REA_R2_COMMAND: "/opt/radare2",
        PATH: "/opt/bin",
        OTHER: "kept",
      });
    } else {
      // POSIX names are case-sensitive: the lowercase registration keys are
      // separate settings and the terminal's uppercase ones survive.
      expect(settings).toEqual({
        REA_R2_COMMAND: "/terminal/radare2",
        PATH: "/terminal/bin",
        rea_r2_command: "/opt/radare2",
        pathext: undefined,
        path: "/opt/bin",
        PATHEXT: "60000",
        OTHER: "kept",
      });
    }
  },
);

test("retains a failed registration-file close returned as a read error", async () => {
  const home = await createTestTempDirectory("rea-doctor-registration-close-");
  const close = vi.fn().mockResolvedValue(undefined);
  const path = join(home, ".config/opencode/opencode.json");
  const failure = new RegularFileCleanupFailure({
    path,
    owner: { close } as never,
    outcome: { kind: "failed", cause: new Error("read failed") },
    cleanupCause: new Error("close failed"),
  });
  const read = vi
    .spyOn(configurationFiles, "readEffectiveClientRegistrationConfiguration")
    .mockResolvedValue(
      err({
        kind: "unreadable",
        path,
        detail: "unreadable",
        cleanupFailure: failure,
      }),
    );
  const host = createSystemDoctorHost({ HOME: home });
  try {
    await host.providerInspections?.(["opencode"]);
    await host.close?.();
    expect(close).toHaveBeenCalledOnce();
  } finally {
    read.mockRestore();
    await host.close?.();
  }
});

test("retries a retained registration-file close after a failed retry", async () => {
  const home = await createTestTempDirectory(
    "rea-doctor-registration-close-retry-",
  );
  const close = vi
    .fn()
    .mockRejectedValueOnce(new Error("close still failed"))
    .mockResolvedValue(undefined);
  const path = join(home, ".config/opencode/opencode.json");
  const failure = new RegularFileCleanupFailure({
    path,
    owner: { close } as never,
    outcome: { kind: "failed", cause: new Error("read failed") },
    cleanupCause: new Error("close failed"),
  });
  const read = vi
    .spyOn(configurationFiles, "readEffectiveClientRegistrationConfiguration")
    .mockResolvedValue(
      err({
        kind: "unreadable",
        path,
        detail: "unreadable",
        cleanupFailure: failure,
      }),
    );
  const host = createSystemDoctorHost({ HOME: home });
  try {
    await host.providerInspections?.(["opencode"]).catch(() => undefined);
    await host.close?.().catch(() => undefined);
    await host.close?.();
    expect(close).toHaveBeenCalledTimes(2);
  } finally {
    read.mockRestore();
    await host.close?.();
  }
});
