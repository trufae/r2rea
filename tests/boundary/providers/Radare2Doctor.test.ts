import { describe, expect, it, vi } from "vitest";

import {
  inspectRadare2Provider,
  inspectRadius2Version,
  parseRadare2Version,
  RADARE2_DOCTOR_SETTINGS,
} from "../../../src/radare2/Radare2Doctor.js";
import { settingAffectsProbe } from "../../../src/doctorRuntime.js";
import { explicitSetupRegistrationEnvironment } from "../../../src/application/SetupRegistrationEnvironment.js";
import * as commands from "../../../src/process/ExecFileOutput.js";

const versionOutput = "radare2 6.2.4 +0 abi:152 @ darwin-arm_64\n";

describe("Radius2 version check", () => {
  it.each([
    ["radius2 1.2.0-rc.1\n", "version_reported", "1.2.0-rc.1", null],
    ["other-tool 1.2.0\n", "unknown", null, "unrecognized_version"],
  ] as const)(
    "reports version output %j using only the fixed version argument",
    async (stdout, status, version, probeCode) => {
      const probe = vi.spyOn(commands, "execFileOutput").mockResolvedValue({
        stdout,
        stderr: "",
        stdoutBytes: Buffer.byteLength(stdout),
        stderrBytes: 0,
      });
      try {
        const signal = new AbortController().signal;
        const environment = { PATH: "/selected/bin" };
        expect(
          await inspectRadius2Version(environment, "linux", signal),
        ).toMatchObject({
          ok: true,
          details: { status, version, probe_code: probeCode },
        });
        expect(probe).toHaveBeenCalledExactlyOnceWith(
          "radius2",
          ["--version"],
          expect.objectContaining({ env: environment, signal }),
        );
      } finally {
        probe.mockRestore();
      }
    },
  );
});

describe("parseRadare2Version", () => {
  it("extracts the semantic version from `radare2 -version` output", () => {
    expect(parseRadare2Version(versionOutput)).toBe("6.2.4");
    expect(parseRadare2Version("radare2 5.9.1\n")).toBe("5.9.1");
  });

  it("returns null for unrecognized output", () => {
    expect(parseRadare2Version("not radare2")).toBeNull();
    expect(parseRadare2Version("")).toBeNull();
  });
});

describe("inspectRadare2Provider", () => {
  it("reports a healthy provider with an r2pipe2-capable version", async () => {
    const inspection = await inspectRadare2Provider(
      { REA_R2_COMMAND: "/selected/r2" },
      {
        platform: "linux",
        runVersion: async () => ({ ok: true, stdout: versionOutput }),
        runInventory: async (command) => {
          expect(command).toBe("/selected/r2");
          return '[{"name":"r2flutter"},{"name":"core_hbc"},{"name":"hexpat"},{"name":"yara"}]\n{"bin":[{"name":"r2unity"},{"name":"hbc.bin"},{"name":"gguf"},{"name":"lua"}]}\n[{"name":"frida"}]\n[{"name":"squashfs"}]\n{"decompilers":["pdc","pd:h"]}\n';
        },
      },
    );
    expect(inspection).toMatchObject({
      id: "radare2",
      configured: true,
      available: true,
      providerVersion: "6.2.4",
    });
    expect(inspection.checks[0]?.details?.plugins).toMatchObject([
      { name: "r2hexpat", status: "loaded" },
      { name: "r2yara", status: "loaded", core: true, bin: null },
      { name: "r2flutter", status: "loaded" },
      { name: "r2hermes", status: "loaded", bin: true, core: true },
      { name: "r2unity", status: "partial", bin: true, core: false },
      { name: "r2garlic", status: "not listed" },
      { name: "r2decomp", status: "not listed" },
      { name: "r2zword", status: "not listed" },
      { name: "pdq", status: "not listed" },
      { name: "r2revng", status: "not listed" },
      { name: "gguf", status: "loaded", bin: true },
      { name: "qjs", status: "not listed" },
      { name: "r2-lua53", status: "not listed" },
      { name: "r2frida", status: "loaded", io: true },
      { name: "io-ewf", status: "not listed" },
      { name: "fs-squash", status: "not listed" },
      { name: "squashfs", status: "loaded", fs: true },
    ]);
    expect(inspection.checks[0]?.details?.decompilers).toEqual(["pdc", "pd:h"]);
  });

  it.each([
    ["", null],
    ["bad fs list\nunknown command", null],
    ['{"decompilers":["pdc"]}', ["pdc"]],
    ['usage\nunknown command\n{"decompilers":["pdc"]}', ["pdc"]],
    ['[]\n[]\n{"decompilers":["pdc"]}', ["pdc"]],
    ['{"decompilers":["pdc"]}\n{"decompilers":[]}', null],
  ] as const)(
    "preserves independent optional registry facts (%s)",
    async (suffix, decompilers) => {
      const result = await inspectRadare2Provider(
        { REA_R2_COMMAND: "/selected/r2" },
        {
          platform: "linux",
          runVersion: async () => ({ ok: true, stdout: versionOutput }),
          runInventory: async () =>
            '[]\n{"bin":[]}\n[{"name":"ewf"}]\n' + suffix,
        },
      );
      expect(result.checks[0]?.details).toMatchObject({
        plugins: expect.arrayContaining([
          expect.objectContaining({ name: "io-ewf", status: "loaded" }),
          expect.objectContaining({ name: "fs-squash", status: "unknown" }),
        ]),
        decompilers,
      });
    },
  );

  it.each(["broken", "[]\n{}", '[]\n{"bin":[null]}'])(
    "leaves an unreadable optional inventory unknown (%s)",
    async (stdout) => {
      const inspection = await inspectRadare2Provider(
        { REA_R2_COMMAND: "/selected/r2" },
        {
          platform: "linux",
          runVersion: async () => ({ ok: true, stdout: versionOutput }),
          runInventory: async () => stdout,
        },
      );
      expect(inspection.available).toBe(true);
      expect(inspection.checks[0]).toMatchObject({
        ok: true,
        details: { plugins: null },
      });
    },
  );

  it("reports a missing executable as a missing dependency", async () => {
    const inspection = await inspectRadare2Provider(
      {},
      {
        platform: "linux",
        runVersion: async () => ({
          ok: false as const,
          code: "ENOENT",
        }),
      },
    );
    expect(inspection.available).toBe(false);
    expect(inspection.providerVersion).toBeNull();
    expect(inspection.checks[0]).toMatchObject({
      name: "radare2-executable",
      ok: false,
      classification: "missing_dependency",
    });
  });

  it("reports an unresolved Windows lookup without running the bare name", async () => {
    const runVersion = vi.fn();
    const inspection = await inspectRadare2Provider(
      { REA_R2_COMMAND: "radare2", PATH: "" },
      { platform: "win32", runVersion },
    );
    expect(runVersion).not.toHaveBeenCalled();
    expect(inspection.available).toBe(false);
    expect(inspection.checks[0]).toMatchObject({
      name: "radare2-executable",
      ok: false,
      code: "ENOENT",
      classification: "missing_dependency",
    });
  });

  it.each([
    ["radare2 5.8.9", "version_below_r2pipe2_floor", "config_drift", "Upgrade"],
    ["unknown banner", "version_unresolved", "unknown", "radare2 -version"],
  ])(
    "diagnoses %s without guessing protocol support",
    async (stdout, code, classification, advice) => {
      const inspection = await inspectRadare2Provider(
        {},
        {
          platform: "linux",
          runVersion: async () => ({ ok: true, stdout }),
        },
      );
      expect(inspection.available).toBe(true);
      expect(inspection.checks[0]).toMatchObject({
        name: "radare2-r2pipe2",
        ok: false,
        code,
        classification,
        remediation: expect.stringContaining(advice),
      });
    },
  );
});

describe("radare2 doctor settings", () => {
  it("declares the executable search settings the probe reads", () => {
    expect(RADARE2_DOCTOR_SETTINGS).toContain("REA_R2_COMMAND");
    expect(RADARE2_DOCTOR_SETTINGS).toContain("PATH");
    expect(RADARE2_DOCTOR_SETTINGS).toContain("PATHEXT");
  });

  it("reads PATH and PATHEXT only while the command is a bare name", () => {
    // A bare name resolves through PATH/PATHEXT, so an unresolved search
    // setting must leave the engine unknown; a recorded path spawns without
    // consulting them, so doctor must not report unknown for it.
    expect(
      settingAffectsProbe(
        "radare2",
        "PATH",
        { REA_R2_COMMAND: "C:\\tools\\r2.exe" },
        "win32",
      ),
    ).toBe(false);
  });

  it("preserves selected radare2 engines in client registrations", () => {
    // Engines selected outside a GUI client's PATH only work through the
    // environment setup records; a registration that loses them makes the
    // MCP tools report missing providers.
    expect(
      explicitSetupRegistrationEnvironment({
        REA_R2_COMMAND: "/opt/r2/bin/radare2",
        REA_RADIFF2_COMMAND: "/opt/r2/bin/radiff2",
        UNRELATED: "not published",
      }),
    ).toEqual({
      REA_R2_COMMAND: "/opt/r2/bin/radare2",
      REA_RADIFF2_COMMAND: "/opt/r2/bin/radiff2",
    });
  });
});
