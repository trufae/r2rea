import { fileIdentity } from "../fixtures/evidenceSubject.js";
import { createHash } from "node:crypto";
import type { Stats } from "node:fs";
import { writeFile } from "node:fs/promises";
import { isAbsolute, join, relative, resolve } from "node:path";
import { PassThrough, Readable } from "node:stream";

import { describe, expect, it, onTestFinished, vi } from "vitest";

import { digestFile } from "../../src/application/reverse/ReverseEngineeringService.js";
import { ok } from "../../src/domain/result.js";
import {
  findsNoExecutable,
  TestReverseEngineeringService as ReverseEngineeringService,
} from "../support/reverseEngineeringService.js";
import { awaitAcknowledgement } from "../fixtures/lifecycleAcknowledgement.js";
import {
  fixtureCommandRepair,
  ownedFailure,
  ownedOutput,
  providerSnapshot,
} from "../support/reverseEngineeringCompositionFixtures.js";
import { createReverseEngineeringService } from "../../src/composition/reverseEngineering.js";
import { projectAnalysisError } from "../../src/domain/analysisErrorProjection.js";
import {
  AnalysisCancelledError,
  AnalysisInputError,
} from "../../src/domain/analysisErrorCore.js";
import { radare2InspectionInputSchema } from "../../src/domain/reverseEngineering.js";
import {
  radare2InspectionCommand,
  radare2InspectionLimitations,
} from "../../src/radare2/Radare2Inspection.js";
import { radare2CommandLimitations } from "../../src/radare2/Radare2Command.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

it.each([
  ["header_fields", "iHj"],
  ["segments", "iSSj"],
  ["maps", "omj"],
  ["section_headers", "iSj"],
] as const)("reads %s from the selected local image", (operation, command) => {
  const path = resolve("sample.elf");
  const input = radare2InspectionInputSchema.parse({ operation, path });
  expect(radare2InspectionCommand(input).slice(-3)).toEqual([
    "-c",
    command,
    path,
  ]);
  if (operation !== "header_fields")
    expect(radare2InspectionLimitations(input).join(" ")).toContain(
      "historical",
    );
});

it.each([
  ["code_signature", "iCj"],
  ["macho_uuid", "ik info/uuid.0"],
  ["raw_strings", "izzj"],
  ["symbols", "isj"],
  ["strings", "izj"],
  ["libraries", "ilj"],
  ["plist", "pFBj $s"],
  ["android_manifest", "pFAj $s"],
  ["apk_manifest", "pFAj $s"],
] as const)(
  "reads %s with a fixed command and the original operand",
  (operation, command) => {
    const path = resolve("folder with spaces", "a;file.apk");
    const input = radare2InspectionInputSchema.parse({ operation, path });
    const args = radare2InspectionCommand(input);
    expect(args.slice(-3)).toEqual([
      "-c",
      command,
      operation === "apk_manifest"
        ? `zip://${path}//AndroidManifest.xml`
        : path,
    ]);
    expect(args.includes("-n")).toBe(command.startsWith("pF"));
  },
);

it.each([
  ["dwarf", "k anal/dwarf/*", false],
  ["dwarf_lines", "idj", false],
  ["dwarf_units", "CLuj", false],
  ["dwarf_files", "idxj", false],
  ["types", "tj", true],
  ["structures", "tsj", true],
  ["signatures", "tfj", true],
  ["enums", "tej", true],
  ["unions", "tuj", true],
  ["typedefs", "ttj", true],
] as const)(
  "keeps %s results and their provenance separate",
  (operation, command, merged) => {
    const path = resolve("example");
    const input = radare2InspectionInputSchema.parse({ operation, path });
    expect(radare2InspectionCommand(input).slice(-3)).toEqual([
      "-c",
      command,
      path,
    ]);
    const limitations = radare2InspectionLimitations(input).join(" ");
    expect(limitations).toContain("External debug");
    expect(limitations.includes("built-ins")).toBe(merged);
  },
);

it("selects the same managed method for CIL disassembly and pdq reconstruction", () => {
  const path = resolve("Arithmetic.dll");
  const address = "0x402051";
  const method = radare2InspectionInputSchema.parse({
    operation: "csharp_method",
    address,
    path,
  });
  const cil = radare2InspectionInputSchema.parse({
    operation: "disassemble",
    symbol: address,
    path,
  });
  expect(radare2InspectionCommand(method).slice(-3)).toEqual([
    "-c",
    "aaa;pdqe.lang=csharp;pdq @ 0x402051",
    path,
  ]);
  expect(radare2InspectionCommand(cil).slice(-3)).toEqual([
    "-c",
    "aaa;pdfj @ 0x402051",
    path,
  ]);
  expect(radare2InspectionLimitations(method).join(" ")).toContain("pdq");
});

it("requests only the selected source address and identifies external text", () => {
  const path = resolve("example");
  const input = radare2InspectionInputSchema.parse({
    operation: "source_line",
    path,
    address: "0x8000040",
  });
  expect(radare2InspectionCommand(input).slice(-3)).toEqual([
    "-c",
    "CLj. @ 0x8000040",
    path,
  ]);
  expect(radare2InspectionLimitations(input).join(" ")).toContain(
    "External debug",
  );
});

it.each([
  ["file_regions", "/mj", "raw file offset"],
  ["yara_rules", "yrv;yrl", "r2yara"],
  ["yara_matches", "yrv;?e Loaded rules;yrl;?e Matching rules;yrsq", "r2yara"],
] as const)("runs %s on a raw file", (operation, command, limitation) => {
  const path = resolve("sample.bin");
  const input = radare2InspectionInputSchema.parse({ operation, path });
  expect(radare2InspectionCommand(input).slice(-6)).toEqual([
    "-n",
    "-m",
    "0x0",
    "-c",
    command,
    path,
  ]);
  expect(radare2InspectionLimitations(input).join(" ")).toContain(limitation);
});

it.each([
  [{ operation: "java_class" }, "java prototypes j"],
  [
    { operation: "java_method", address: "0x13b" },
    "aa;pdqe.lang=java;pdq @ 0x13b",
  ],
  [
    { operation: "filesystem_list", filesystem: "zip", directory: "/" },
    "m /image zip 0x0;mdj base64:L2ltYWdlLw==",
  ],
] as const)(
  "inspects JVM classes and archive entries with radare2",
  (selection, command) => {
    const path = resolve("sample");
    const input = radare2InspectionInputSchema.parse({ path, ...selection });
    expect(radare2InspectionCommand(input).slice(-3)).toEqual([
      "-c",
      command,
      path,
    ]);
  },
);

it.each([
  [{ operation: "resources" }, "iuj"],
  [{ operation: "slices" }, "iaj"],
  [{ operation: "resource_read", resource_index: 0 }, "b 4096;iurj 0 0"],
  [
    { operation: "resource_read", resource_index: 7, member_offset: 8192 },
    "b 4096;iurj 7 8192",
  ],
] as const)(
  "reads resource and slice metadata without a write command",
  (selection, command) => {
    const path = resolve("sample");
    const input = radare2InspectionInputSchema.parse({ path, ...selection });
    expect(radare2InspectionCommand(input).slice(-3)).toEqual([
      "-c",
      command,
      path,
    ]);
  },
);

it("requests EVM inference over deployed bytes without loading a container", () => {
  const path = resolve("runtime.bin");
  const input = radare2InspectionInputSchema.parse({
    operation: "evm_interface",
    path,
  });
  expect(radare2InspectionCommand(input).slice(-10)).toEqual([
    "-a",
    "evm",
    "-b",
    "32",
    "-n",
    "-m",
    "0x0",
    "-c",
    "aeEj",
    path,
  ]);
  expect(radare2InspectionLimitations(input).join(" ")).toContain(
    "ABI candidates",
  );
});

it("keeps image, filesystem and member offsets separate and quotes the entire virtual path", () => {
  const path = resolve("image.bin");
  const member = "/folder/notes ; & @.txt";
  const input = radare2InspectionInputSchema.parse({
    operation: "filesystem_read",
    path,
    file_offset: 2318,
    filesystem: "tar",
    member,
    member_offset: 256,
  });
  const encoded = Buffer.from("/image" + member).toString("base64");
  expect(radare2InspectionCommand(input).slice(-6)).toEqual([
    "-n",
    "-m",
    "0x0",
    "-c",
    "m /image tar 0x90e;mcj base64:" + encoded + " 256",
    path,
  ]);
  const root = radare2InspectionInputSchema.parse({
    operation: "filesystem_list",
    path,
    filesystem: "ubifs",
  });
  expect(root).toMatchObject({ directory: "/", file_offset: 0 });
  expect(radare2InspectionCommand(root).at(-2)).toBe(
    "m /image ubifs 0x0;mdj base64:L2ltYWdlLw==",
  );
  const stream = radare2InspectionInputSchema.parse({
    operation: "compressed_stream",
    path,
    file_offset: 15,
  });
  expect(radare2InspectionCommand(stream).at(-2)).toBe("prgj @ 0xf");
});

it("keeps exact catalog IDs, member paths, and physical bounds in forensic commands", () => {
  const command = (fields: Record<string, unknown>) =>
    radare2InspectionCommand(
      radare2InspectionInputSchema.parse({
        path: "image.bin",
        filesystem: "ext4",
        file_offset: 7,
        ...fields,
      }),
    ).at(-2);
  expect(
    command({
      operation: "filesystem_version_read",
      filesystem: "hfsplus",
      entry: "9223372036854784796",
      version_index: 0,
      member_offset: 3,
    }),
  ).toBe("m /image hfsplus 0x7;b 4096;mcvj /image 0 3 9223372036854784796");
  const entry = "/data/log ; @";
  expect(command({ operation: "filesystem_versions", entry })).toBe(
    "m /image ext2 0x7;mivj base64:" +
      Buffer.from("/image" + entry).toString("base64"),
  );
  expect(
    command({
      operation: "filesystem_carve",
      area: "orphan",
      from_offset: 21,
      to_offset: 125,
    }),
  ).toBe(
    "m /image ext2 0x7;e fs.cwd=/image;e search.verbose=false;e search.in=fs.lost;e search.from=21;e search.to=125;/mj",
  );
  expect(
    command({
      operation: "filesystem_map",
      from_offset: 21,
      to_offset: 125,
      cells: 4,
    }),
  ).toBe(
    "m /image ext2 0x7;e fs.cwd=/image;e zoom.from=21;e zoom.to=125;pzgj 4",
  );
  expect(command({ operation: "filesystem_deleted", directory_id: "0" })).toBe(
    "m /image ext2 0x7;mdxj /image 0",
  );
  expect(
    command({
      operation: "filesystem_journal",
      journal_view: "names",
      sequence: 201,
    }),
  ).toBe("m /image ext2 0x7;m:ext2 journal-namesj /image 201");
});

it.each([
  {
    operation: "filesystem_deleted",
    filesystem: "fat",
    directory_id: "12",
    depth: 2,
  },
  { operation: "filesystem_recover", filesystem: "ext2", entry: "/live" },
  { operation: "filesystem_recover", filesystem: "ext2", entry: "12;?" },
  {
    operation: "filesystem_recover",
    filesystem: "ntfs",
    entry: "12",
    recovery_mode: "contiguous",
  },
  {
    operation: "filesystem_info",
    filesystem: "hfsplus",
    entry: "18446744073709551615",
  },
  {
    operation: "filesystem_info",
    filesystem: "hfsplus",
    entry: "18446744073709551616",
  },
  {
    operation: "filesystem_version_read",
    filesystem: "ext2",
    entry: "12",
    version_index: -1,
  },
  {
    operation: "filesystem_extents",
    filesystem: "ext2",
    entry: "/live",
    recovery_mode: "chain",
  },
  {
    operation: "filesystem_carve",
    filesystem: "ext4",
    area: "free",
    pattern_hex: "faa",
  },
  {
    operation: "filesystem_carve",
    filesystem: "ext4",
    area: "free",
    pattern_hex: "aa;?",
  },
  {
    operation: "filesystem_carve",
    filesystem: "ext4",
    area: "slack",
    from_offset: 10,
    to_offset: 10,
  },
  {
    operation: "filesystem_map",
    filesystem: "ext4",
    from_offset: 10,
    to_offset: 1,
  },
  {
    operation: "filesystem_journal",
    filesystem: "ext2",
    journal_view: "names",
  },
  { operation: "filesystem_journal", filesystem: "fat" },
  { operation: "filesystem_deleted", filesystem: "tar" },
  { operation: "filesystem_carve", filesystem: "ubifs", area: "deleted" },
  { operation: "filesystem_list", filesystem: "posix" },
  { operation: "filesystem_list", filesystem: "tar", directory: "/dir/../x" },
  { operation: "filesystem_read", filesystem: "iso9660" },
  { operation: "filesystem_read", filesystem: "tar", member: "relative" },
  {
    operation: "filesystem_read",
    filesystem: "tar",
    member: "/x",
    member_offset: -1,
  },
  { operation: "compressed_stream", file_offset: 1.5 },
  { operation: "compressed_stream", file_offset: Number.MAX_SAFE_INTEGER + 1 },
  { operation: "file_regions", file_offset: 5 },
])("rejects incompatible region arguments for $operation", (selection) => {
  expect(
    radare2InspectionInputSchema.safeParse({ path: "image.bin", ...selection })
      .success,
  ).toBe(false);
});

it.each([
  ["dex_info", "pd:Gi"],
  ["dex_method", "pd:G @ 0x1c0"],
  ["dex_class", "pd:Gc @ 0x1c0"],
  ["dex_classes", "pd:Ga"],
] as const)(
  "routes %s to r2garlic with the selected scope",
  (operation, command) => {
    const path = resolve("classes.dex");
    const input = radare2InspectionInputSchema.parse({
      operation,
      path,
      ...(command.includes("@") ? { address: "0x1c0" } : {}),
    });
    expect(radare2InspectionCommand(input).slice(-3)).toEqual([
      "-c",
      command,
      path,
    ]);
    expect(radare2InspectionLimitations(input).join(" ")).toContain("r2garlic");
  },
);

it.each([
  { operation: "source_line" },
  { operation: "csharp_method" },
  { operation: "csharp_method", address: "0x10;ij" },
  { operation: "csharp_method", address: "0x10", symbol: "0x11" },
  { operation: "source_line", address: "0x10;ij" },
  { operation: "dex_class" },
  { operation: "resource_read", resource_index: -1 },
  { operation: "resource_read", resource_index: 4294967296 },
  { operation: "resource_read", resource_index: 0, member_offset: -2 },
  { operation: "resource_read", resource_index: "0;ii" },
  { operation: "java_method", address: "0x13b;ij" },
  { operation: "dex_method", address: "0x1c0;ij" },
  { operation: "dex_method", address: "0x10000000000000000" },
  { operation: "dex_classes", address: "0x1c0" },
])(
  "rejects ambiguous or invalid address selections for $operation",
  (selection) => {
    expect(
      radare2InspectionInputSchema.safeParse({
        path: "classes.dex",
        ...selection,
      }).success,
    ).toBe(false);
  },
);

it.each(["fileInspection", "radare2"] as const)(
  "recovers a bounded %s capture after the caller raises output admission",
  async (provider) => {
    const directory = await createTestTempDirectory(
      "rea-reverse-output-admission-",
    );
    const path = join(directory, "input.bin");
    await writeFile(path, "selected artifact");
    const profile = {
      executable: process.execPath,
      arguments: ["-e", "process.stdout.write('complete-output')"],
      repair: fixtureCommandRepair,
      identity: {
        id: "fixture-command",
        name: "Fixture command",
        version: "1",
      },
    };
    const service = new ReverseEngineeringService({
      commands: {
        fileInspection: () => ok(profile),
        radare2: () => ok(profile),
        radiff2: () => ok(profile),
      },
    });
    const inspect = (max_output_bytes: number) =>
      provider === "fileInspection"
        ? service.inspectWithRadare2({
            operation: "architectures",
            max_output_bytes,
          })
        : service.executeRadare2Command({
            path,
            command: "iI",
            max_output_bytes,
          });
    try {
      const limited = await inspect(8);
      if (!limited.ok) throw limited.error;
      expect(limited.value.normalized_result).toMatchObject({
        stdout: "complete",
        output_budget_bytes: 8,
        output_budget_source: "request",
        output_truncated: true,
        output_limit: {
          control_kind: "parameter",
          parameter: "max_output_bytes",
          effective_value: 8,
          unit: "bytes",
          minimum: 1,
          default_value: 16 * 1024 * 1024,
          applies_at: "next_call",
        },
        completion_status: "unknown",
      });
      expect(limited.value.parameters).toMatchObject({ max_output_bytes: 8 });
      expect(limited.value.limitations).toContainEqual(
        expect.stringContaining("max_output_bytes=8"),
      );
      expect(limited.value.limitations.join(" ")).not.toContain(
        "--max-output-bytes",
      );
      const recovered = await inspect(32);
      if (!recovered.ok) throw recovered.error;
      expect(recovered.value.normalized_result).toMatchObject({
        stdout: "complete-output",
        output_budget_bytes: 32,
        output_budget_source: "request",
        output_truncated: false,
        completion_status: "complete",
      });
      expect(recovered.value.normalized_result).not.toHaveProperty(
        "output_limit",
      );
      expect(recovered.value.parameters).toMatchObject({
        max_output_bytes: 32,
      });
    } finally {
      await service.close();
    }
  },
);

describe("reverse engineering command services", () => {
  it("marks max-buffer termination as unknown completion while retaining output", async () => {
    const directory = await createTestTempDirectory(
      "rea-fileInspection-max-buffer-",
    );
    const path = join(directory, "fixture.bin");
    await writeFile(path, "fixture");
    const service = new ReverseEngineeringService({
      runOwned: async () => {
        throw ownedFailure(
          "output-limit",
          ownedOutput("captured partial output", "", {
            exitCode: null,
            signal: "SIGTERM",
            diagnosticTruncated: true,
          }),
        );
      },
    });

    const result = await service.executeRadare2Command({
      path,
      command: "wx 00 @ 0",
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.normalized_result).toMatchObject({
        stdout: "captured partial output",
        exit_code: null,
        output_truncated: true,
        completion_status: "unknown",
      });
      expect(result.value.limitations).toContainEqual(
        expect.stringContaining("max_output_bytes=16777216"),
      );
    }
  });
});

it("uses one selected environment snapshot for provider selection and execution", async () => {
  const directory = await createTestTempDirectory("rea-provider-environment-");
  const path = join(directory, "fixture.bin");
  await writeFile(path, Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
  const selectedEnvironment = {
    REA_R2_COMMAND: "/selected/radare2",
    PATH: "/selected/bin",
    SELECTED_VALUE: "captured",
  };
  const calls: { command: string; env: NodeJS.ProcessEnv | undefined }[] = [];
  const service = createReverseEngineeringService(selectedEnvironment, {
    processes: {
      lookup: findsNoExecutable,
      runOwned: async (spawn) => {
        calls.push({ command: spawn.command, env: spawn.env });
        return ownedOutput("headers");
      },
    },
  });
  selectedEnvironment.REA_R2_COMMAND = "/changed/radare2";
  selectedEnvironment.SELECTED_VALUE = "changed after construction";

  const result = await service.executeRadare2Command({
    path,
    command: "iI",
  });
  expect(result.ok).toBe(true);
  expect(calls).toEqual([
    {
      command: resolve("/selected/radare2"),
      env: {
        REA_R2_COMMAND: "/selected/radare2",
        PATH: "/selected/bin",
        SELECTED_VALUE: "captured",
      },
    },
  ]);
});

it("marks signal-terminated provider commands as unknown completion", async () => {
  const directory = await createTestTempDirectory("rea-provider-signal-exit-");
  const path = join(directory, "fixture.bin");
  await writeFile(path, "fixture");
  let invocation = 0;
  const service = new ReverseEngineeringService({
    runOwned: async () => {
      invocation += 1;
      if (invocation === 1)
        throw ownedFailure(
          "process",
          ownedOutput("partial output", "", {
            exitCode: null,
            signal: "SIGKILL",
          }),
        );
      return ownedOutput("ordinary partial output", "ordinary diagnostic", {
        exitCode: 2,
      });
    },
  });

  const signaled = await service.executeRadare2Command({
    path,
    command: "wx 00 @ 0",
  });
  expect(signaled.ok).toBe(true);
  if (signaled.ok) {
    expect(signaled.value.normalized_result).toMatchObject({
      stdout: "partial output",
      exit_code: null,
      signal: "SIGKILL",
      completion_status: "unknown",
    });
    expect(signaled.value.limitations.join(" ")).toContain("signal");
  }
  const ordinaryExit = await service.executeRadare2Command({
    path,
    command: "iI",
  });
  expect(ordinaryExit.ok).toBe(true);
  if (ordinaryExit.ok) {
    expect(ordinaryExit.value.normalized_result).toMatchObject({
      stdout: "ordinary partial output",
      exit_code: 2,
      signal: null,
      completion_status: "complete",
    });
    expect(ordinaryExit.value.limitations.join(" ")).not.toContain(
      "terminated by signal",
    );
    expect(ordinaryExit.value.limitations).toContainEqual(
      expect.stringMatching(
        /files.*network.*outside the selected artifact.*not bound to Evidence/iu,
      ),
    );
    expect(ordinaryExit.value.limitations).toEqual(
      expect.arrayContaining([
        ...radare2CommandLimitations({ path, command: "iI" }),
      ]),
    );
  }
});

describe("Radare2 command evidence", () => {
  it("defaults Radare2 to plain presentation and preserves caller-selected colour on nonzero exits", async () => {
    const directory = await createTestTempDirectory("rea-radare2-");
    const path = join(directory, "fixture with spaces.bin");
    const callerPath = relative(process.cwd(), path);
    await writeFile(path, "fixture");
    const calls: { command: string; args: readonly string[] }[] = [];
    const service = new ReverseEngineeringService({
      environment: { REA_R2_COMMAND: "/tools/radare2" },
      runOwned: async (spawn) => {
        calls.push({ command: spawn.command, args: spawn.arguments });
        return ownedOutput(
          "\u001b[31mpartial data\u001b[0m\n",
          "command error",
          { exitCode: 2 },
        );
      },
    });

    const command = "e scr.color=1;pd 1";
    const result = await service.executeRadare2Command({
      path: callerPath,
      command,
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const lookupPath = result.value.subject?.local_path;
    expect(isAbsolute(lookupPath ?? "")).toBe(true);
    expect(fileIdentity(result.value.subject).sha256).toBe(
      createHash("sha256").update("fixture").digest("hex"),
    );
    expect(calls).toEqual([
      {
        command: resolve("/tools/radare2"),
        args: [
          "-N",
          "-q",
          "-e",
          "scr.color=0",
          "-e",
          "scr.utf8=0",
          "-c",
          command,
          lookupPath,
        ],
      },
    ]);
    expect(result.value.normalized_result).toMatchObject({
      stdout: "\u001b[31mpartial data\u001b[0m\n",
      stderr: "command error",
      exit_code: 2,
      completion_status: "complete",
    });
    expect(result.value.limitations.join(" ")).not.toContain(
      "terminated by signal",
    );
    expect(result.value.normalized_result).toMatchObject({
      stdout: "\u001b[31mpartial data\u001b[0m\n",
    });
    expect(result.value.limitations).toContainEqual(
      expect.stringMatching(
        /files.*network.*outside the selected artifact.*not bound to Evidence/iu,
      ),
    );
    expect(result.value.limitations).toEqual(
      expect.arrayContaining([
        ...radare2CommandLimitations({ path: callerPath, command }),
      ]),
    );
    expect(result.value.parameters).toMatchObject({
      path: callerPath,
      command,
      provider_executable: resolve("/tools/radare2"),
    });
    expect(result.value.parameters.command_arguments).toEqual(calls[0]?.args);
    expect(result.value.provider.id).toBe("radare2");
  });

  it.each(["iI\nq", "wx\u0000 00"])(
    "rejects malformed Radare2 command %j before launching the provider",
    async (command) => {
      const directory = await createTestTempDirectory("rea-radare2-input-");
      const path = join(directory, "fixture.bin");
      await writeFile(path, "fixture");
      let invoked = false;
      const service = new ReverseEngineeringService({
        runOwned: async () => {
          invoked = true;
          return ownedOutput();
        },
      });

      const result = await service.executeRadare2Command({
        path,
        command,
      });
      expect(result).toMatchObject({
        ok: false,
        error: {
          _tag: "AnalysisInputError",
          operation: "execute_radare2_command",
        },
      });
      expect(invoked).toBe(false);
    },
  );

  it("preserves pre and post artifact digests when an unrestricted Radare2 command changes the file", async () => {
    const directory = await createTestTempDirectory("rea-radare2-mutation-");
    const path = join(directory, "fixture.bin");
    await writeFile(path, "before");
    const service = new ReverseEngineeringService({
      runOwned: async () => {
        await writeFile(path, "after");
        return ownedOutput("changed");
      },
    });

    const result = await service.executeRadare2Command({
      path,
      command: "wx 00 @ 0",
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(fileIdentity(result.value.subject).sha256).toBe(
      createHash("sha256").update("before").digest("hex"),
    );
    expect(result.value.normalized_result).toMatchObject({
      artifact_sha256_after: createHash("sha256").update("after").digest("hex"),
      artifact_changed: true,
    });
    expect(result.value.limitations).toContainEqual(
      expect.stringMatching(
        /may have changed the artifact.*pre-run and post-run digests/iu,
      ),
    );
  });
});

it("passes decoder and map inputs to Radare2 before the path and records them", async () => {
  const directory = await createTestTempDirectory("rea-radare2-load-");
  const path = join(directory, "flash.bin");
  await writeFile(path, Buffer.from([0x70, 0x47]));
  const calls: (readonly string[])[] = [];
  const service = new ReverseEngineeringService({
    environment: { REA_R2_COMMAND: "/tools/radare2" },
    runOwned: async (spawn) => {
      calls.push(spawn.arguments);
      return ownedOutput("bx lr\n");
    },
  });
  const input = {
    path,
    command: "pi 1",
    asm_arch: "arm",
    asm_bits: 16 as const,
    asm_cpu: "cortexm",
    base_address: "0x08000000",
  };

  const result = await service.executeRadare2Command(input);
  if (!result.ok) throw result.error;
  const argv = [
    "-N",
    "-q",
    "-e",
    "scr.color=0",
    "-e",
    "scr.utf8=0",
    "-a",
    "arm",
    "-b",
    "16",
    "-e",
    "asm.cpu=cortexm",
    "-n",
    "-m",
    "0x08000000",
    "-c",
    "pi 1",
    path,
  ];
  // The command is the last launch; a provider probe may precede it.
  expect(calls.at(-1)).toEqual(argv);
  expect(result.value.parameters).toMatchObject({
    ...input,
    command_arguments: argv,
  });
  expect(result.value.limitations).toEqual(
    expect.arrayContaining([...radare2CommandLimitations(input)]),
  );
});

it("checks the spelling of decoder and map inputs and the declared Radare2 widths", async () => {
  const directory = await createTestTempDirectory("rea-radare2-load-input-");
  const path = join(directory, "image.bin");
  await writeFile(path, "image");
  const calls: (readonly string[])[] = [];
  const service = new ReverseEngineeringService({
    runOwned: async (spawn) => {
      calls.push(spawn.arguments);
      return ownedOutput();
    },
  });

  // Test spelling independently of which plugins are available.
  for (const [selection, flags] of [
    [{ asm_arch: "6502", asm_bits: 8 }, ["-a", "6502", "-b", "8"]],
    [{ asm_arch: "x86.nasm", asm_bits: 64 }, ["-a", "x86.nasm", "-b", "64"]],
    [{ asm_cpu: "c55x+" }, ["-e", "asm.cpu=c55x+"]],
    [{ asm_cpu: "c166-generic" }, ["-e", "asm.cpu=c166-generic"]],
    [{ asm_cpu: "ATxmega128a4u" }, ["-e", "asm.cpu=ATxmega128a4u"]],
    [{ asm_arch: "i4004", asm_bits: 4 }, ["-a", "i4004", "-b", "4"]],
    [{ asm_bits: 32 }, ["-b", "32"]],
    [{ base_address: "0x0" }, ["-n", "-m", "0x0"]],
    [
      { base_address: "0xFFFFFFFFFFFFFFFF" },
      ["-n", "-m", "0xFFFFFFFFFFFFFFFF"],
    ],
  ] as const) {
    const result = await service.executeRadare2Command({
      path,
      command: "e asm.arch",
      ...selection,
    });
    if (!result.ok) throw result.error;
    expect(result.value.parameters.command_arguments).toEqual([
      "-N",
      "-q",
      "-e",
      "scr.color=0",
      "-e",
      "scr.utf8=0",
      ...flags,
      "-c",
      "e asm.arch",
      path,
    ]);
  }

  calls.length = 0;
  for (const [field, value] of [
    ["asm_arch", ""],
    ["asm_arch", "arm;q"],
    ["asm_arch", "arm x"],
    ["asm_arch", "-q"],
    ["asm_cpu", "?"],
    ["asm_cpu", "cortex=m"],
    ["asm_bits", 0],
    ["asm_bits", 1],
    ["asm_bits", 17],
    ["asm_bits", 48],
    ["asm_bits", 65],
    ["asm_bits", 16.5],
    ["asm_bits", "16"],
    ["base_address", "0x"],
    ["base_address", "08000000"],
    ["base_address", "0X08000000"],
    ["base_address", "0x10000000000000000"],
  ] as const) {
    const result = await service.executeRadare2Command({
      path,
      command: "e asm.arch",
      [field]: value,
    });
    if (result.ok) throw new Error(`${field}=${String(value)} was accepted`);
    expect(projectAnalysisError(result.error)).toMatchObject({
      code: "invalid_request",
      details: {
        operation: "execute_radare2_command",
        issues: [expect.objectContaining({ path: [field] })],
      },
    });
  }
  expect(calls).toEqual([]);
});

it("retains partial Evidence when a provider command times out", async () => {
  const directory = await createTestTempDirectory(
    "rea-radare2-timeout-partial-",
  );
  const path = join(directory, "fixture.bin");
  await writeFile(path, "before");
  const service = new ReverseEngineeringService({
    runOwned: async () => {
      throw ownedFailure(
        "timeout",
        ownedOutput("captured before timeout", "still running", {
          exitCode: null,
          signal: "SIGTERM",
        }),
      );
    },
  });

  const result = await service.executeRadare2Command({
    path,
    command: "wx 00 @ 0",
  });
  expect(result.ok).toBe(false);
  if (!result.ok) {
    expect(result.error._tag).toBe("AnalysisTimeoutError");
    expect(JSON.stringify(result.error.partialObservation)).not.toContain(
      "command_timeout_ms",
    );
    expect(result.error.partialObservation).toMatchObject({
      operation: "execute_radare2_command",
      normalized_result: {
        stdout: "captured before timeout",
        stderr: "still running",
        completion_status: "unknown",
        signal: "SIGTERM",
        artifact_sha256_after: expect.any(String),
      },
      raw_result: null,
    });
    expect(JSON.stringify(projectAnalysisError(result.error))).toContain(
      "captured before timeout",
    );
    const projected = projectAnalysisError(result.error);
    expect(projected.message).toContain("command_timeout_ms");
    // The deadline names the provider whose command it bounded.
    expect(projected.message).toContain("radare2 command");
    expect(projected.message).not.toContain("fileInspection");
    expect(projected.message).toContain("120000 ms");
    expect(projected.remediation.action).toContain("120000");
  }
});

it("keeps a selected architecture deadline on Evidence", async () => {
  const service = new ReverseEngineeringService({
    runOwned: async () => ownedOutput("elf64-x86-64\n"),
  });
  const selected = await service.inspectWithRadare2({
    operation: "architectures",
    command_timeout_ms: 5_000,
  });
  expect(selected.ok).toBe(true);
  if (!selected.ok) return;
  expect(selected.value.parameters).toMatchObject({
    operation: "architectures",
    command_timeout_ms: 5_000,
  });
  expect(selected.value.parameters).not.toHaveProperty("path");

  const omitted = await service.inspectWithRadare2({
    operation: "architectures",
  });
  expect(omitted.ok).toBe(true);
  if (!omitted.ok) return;
  expect(omitted.value.parameters).not.toHaveProperty("command_timeout_ms");
});

it("shares one preflight deadline across stat and digest", async () => {
  const stat = async (): Promise<Stats> => {
    await new Promise((resolve) => setTimeout(resolve, 150));
    return { isFile: () => true } as Stats;
  };
  const open = () => {
    const stream = new PassThrough();
    return stream as unknown as ReturnType<
      typeof import("node:fs").createReadStream
    >;
  };
  // The 150 ms stat and the stalled digest share one 200 ms deadline on a
  // fake clock: the digest must time out at 200 ms, not 150 + 200 ms.
  vi.useFakeTimers();
  onTestFinished(() => {
    vi.useRealTimers();
  });
  let outcome: unknown;
  void digestFile("/tmp/rea-preflight-deadline", {
    stat,
    timeoutMs: 200,
    open,
  }).then(
    () => {
      outcome = "digested";
    },
    (cause: unknown) => {
      outcome = cause;
    },
  );
  await vi.advanceTimersByTimeAsync(199);
  expect(outcome).toBeUndefined();
  await vi.advanceTimersByTimeAsync(1);
  expect(outcome).toMatchObject({ code: "ETIMEDOUT" });
});

/** Joins a destroyed stream's close within a bound. */
const joinClose = async (stream: Readable): Promise<void> => {
  if (stream.closed) return;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      new Promise<void>((resolve) => stream.once("close", () => resolve())),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(
          () => reject(new Error("the stalled stream did not close")),
          1_000,
        );
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
};

/**
 * A stream whose open stalls, as on an unresponsive mount, until the test
 * answers it. `release` answers the open, even after a failed assertion, and
 * joins the stream's close within a bound.
 */
const stalledOpen = () => {
  let held: (() => void) | undefined;
  const stream = new Readable({
    construct(callback) {
      held = callback;
    },
    read() {},
  });
  const answer = (): void => {
    const callback = held;
    held = undefined;
    callback?.();
  };
  const release = async (): Promise<void> => {
    answer();
    stream.destroy();
    await joinClose(stream);
  };
  return { stream, answer, release };
};

/**
 * A stream that opens and then holds a read, as an unresponsive mount can,
 * until the test answers it. Like a file stream, it closes only after the read
 * in flight returns. `release` answers the read, even after a failed
 * assertion, and joins the stream's close within a bound.
 */
const stalledRead = () => {
  let held: (() => void) | undefined;
  const stream = new Readable({
    read() {},
    destroy(error, callback) {
      held = () => callback(error);
    },
  });
  queueMicrotask(() => stream.emit("open", 3));
  const answer = (): void => {
    const callback = held;
    held = undefined;
    callback?.();
  };
  const release = async (): Promise<void> => {
    stream.destroy();
    answer();
    await joinClose(stream);
  };
  return { stream, answer, release };
};

/**
 * A stream that reads its content and then holds its close, as an
 * unresponsive mount can, until the test answers it. `release` answers the
 * close, even after a failed assertion, and joins it within a bound.
 */
const stalledClose = () => {
  let held: (() => void) | undefined;
  const stream = new Readable({
    read() {
      this.push(Buffer.from("x"));
      this.push(null);
    },
    destroy(error, callback) {
      held = () => callback(error);
    },
  });
  const answer = (): void => {
    const callback = held;
    held = undefined;
    callback?.();
  };
  const release = async (): Promise<void> => {
    stream.destroy();
    answer();
    await joinClose(stream);
  };
  return { stream, answer, release };
};

it.each(["deadline", "cancellation"] as const)(
  "ends a digest on its %s while the file's open is still pending",
  async (interruption) => {
    const controller = new AbortController();
    const stat = async (): Promise<Stats> => ({ isFile: () => true }) as Stats;
    let stalled: ReturnType<typeof stalledOpen> | undefined;
    const open = () => {
      stalled = stalledOpen();
      return stalled.stream as unknown as ReturnType<
        typeof import("node:fs").createReadStream
      >;
    };
    try {
      const digest = digestFile("/tmp/rea-stalled-open", {
        signal: controller.signal,
        stat,
        timeoutMs: interruption === "deadline" ? 50 : 10_000,
        open,
      }).catch((cause: unknown) => cause);
      if (interruption === "cancellation")
        setTimeout(() => controller.abort("stop the digest"), 20);
      let timer: ReturnType<typeof setTimeout> | undefined;
      const failure = await Promise.race([
        digest,
        new Promise((resolve) => {
          timer = setTimeout(() => resolve("still waiting"), 1_000);
        }),
      ]);
      clearTimeout(timer);
      expect(failure).toMatchObject(
        interruption === "deadline"
          ? { code: "ETIMEDOUT" }
          : { _tag: "AnalysisCancelledError", cause: "stop the digest" },
      );
      expect(stalled?.stream.destroyed).toBe(true);
    } finally {
      await stalled?.release();
    }
  },
);

it.each([
  ["open", stalledOpen],
  ["read", stalledRead],
  ["close", stalledClose],
] as const)(
  "ends a hash at its deadline on a stalled %s, and a later hash of the path starts its own read",
  async (operation, stall) => {
    const stat = async (): Promise<Stats> => ({ isFile: () => true }) as Stats;
    let stalled: ReturnType<typeof stall> | undefined;
    const opened: Readable[] = [];
    // The first stream stalls until the test answers it; a later one reads "x".
    const open = () => {
      const stream =
        opened.length === 0
          ? (stalled = stall()).stream
          : Readable.from([Buffer.from("x")]);
      opened.push(stream);
      return stream as unknown as ReturnType<
        typeof import("node:fs").createReadStream
      >;
    };
    const path = `/tmp/rea-unreturned-${operation}`;
    try {
      await expect(
        digestFile(path, { stat, timeoutMs: 50, open }),
      ).rejects.toMatchObject({ code: "ETIMEDOUT" });
      expect(stalled?.stream.destroyed).toBe(true);
      // Nothing tracks the stalled step, so the next hash does not wait for it.
      await expect(
        digestFile(path, { stat, timeoutMs: 1_000, open }),
      ).resolves.toBe(createHash("sha256").update("x").digest("hex"));
      expect(opened).toHaveLength(2);
    } finally {
      await stalled?.release();
    }
  },
);

it("lets hashes of the same path read at the same time", async () => {
  const stat = async (): Promise<Stats> => ({ isFile: () => true }) as Stats;
  const opened: Readable[] = [];
  let acknowledge: (() => void) | undefined;
  const bothOpened = new Promise<void>((resolve) => {
    acknowledge = resolve;
  });
  const open = () => {
    const stream = new Readable({ read() {} });
    opened.push(stream);
    if (opened.length === 2) acknowledge?.();
    return stream as unknown as ReturnType<
      typeof import("node:fs").createReadStream
    >;
  };
  const path = "/tmp/rea-concurrent-digest";
  const digests = Promise.allSettled([
    digestFile(path, { stat, timeoutMs: 1_000, open }),
    digestFile(path, { stat, timeoutMs: 1_000, open }),
  ]);
  try {
    // Neither hash waits for the other: both open the file before either
    // reads it.
    await awaitAcknowledgement(bothOpened, digests, "the second hash's open");
    for (const stream of opened) {
      stream.push("x");
      stream.push(null);
    }
    const expected = createHash("sha256").update("x").digest("hex");
    expect(await digests).toEqual([
      { status: "fulfilled", value: expected },
      { status: "fulfilled", value: expected },
    ]);
  } finally {
    // A failed wait leaves the hashes reading; end them and join them.
    for (const stream of opened) stream.destroy(new Error("test finished"));
    await digests;
  }
});

it("retains an explicit null reason when digest admission is already cancelled", async () => {
  const controller = new AbortController();
  controller.abort(null);
  await expect(
    digestFile("/tmp/rea-cancelled-digest", { signal: controller.signal }),
  ).rejects.toMatchObject({
    _tag: "AnalysisCancelledError",
    cause: null,
  });
});

it("retains an object reason when cancellation interrupts an active digest stream", async () => {
  const controller = new AbortController();
  const reason = { source: "caller digest cancellation" };
  const stat = async (): Promise<Stats> => ({ isFile: () => true }) as Stats;
  const open = () => {
    const stream = new PassThrough();
    queueMicrotask(() => controller.abort(reason));
    return stream as unknown as ReturnType<
      typeof import("node:fs").createReadStream
    >;
  };
  const failure: unknown = await digestFile("/tmp/rea-cancelled-stream", {
    signal: controller.signal,
    stat,
    timeoutMs: 1_000,
    open,
  }).catch((cause: unknown) => cause);
  expect(failure).toBeInstanceOf(AnalysisCancelledError);
  if (!(failure instanceof AnalysisCancelledError))
    throw new Error("Expected digest cancellation");
  expect(failure.cause).toBe(reason);
});

it("forwards selected and omitted deadlines through the production command runner", async () => {
  const directory = await createTestTempDirectory("rea-owned-timeout-");
  const path = join(directory, "fixture.bin");
  await writeFile(path, "before");
  const timeouts: (number | null)[] = [];
  const service = new ReverseEngineeringService({
    runOwned: async (_spawn, limits) => {
      timeouts.push(limits.timeoutMs);
      return providerSnapshot();
    },
  });
  const selected = await service.executeRadare2Command({
    path,
    command: "i",
    command_timeout_ms: 5_000,
  });
  expect(selected.ok).toBe(true);
  const omitted = await service.executeRadare2Command({
    path,
    command: "i",
  });
  expect(omitted.ok).toBe(true);
  expect(timeouts).toEqual([5_000, 120_000]);
});

it("applies a caller-selected one-shot deadline on the next call", async () => {
  const directory = await createTestTempDirectory(
    "rea-radare2-timeout-selected-",
  );
  const path = join(directory, "fixture.bin");
  await writeFile(path, "before");
  const timeouts: number[] = [];
  const service = new ReverseEngineeringService({
    runOwned: async (_spawn, limits) => {
      timeouts.push(limits.timeoutMs ?? -1);
      throw ownedFailure(
        "timeout",
        ownedOutput("", "", { exitCode: null, signal: "SIGTERM" }),
      );
    },
  });

  const selected = await service.executeRadare2Command({
    path,
    command: "i",
    command_timeout_ms: 5_000,
  });
  expect(selected.ok).toBe(false);
  if (!selected.ok) {
    expect(selected.error).toMatchObject({ timeoutMs: 5_000 });
    expect(projectAnalysisError(selected.error).message).toContain("5000 ms");
    expect(selected.error.partialObservation).toMatchObject({
      parameters: { command_timeout_ms: 5_000 },
    });
  }
  expect(timeouts).toEqual([5_000]);
  for (const command_timeout_ms of [0, 2_147_483_648]) {
    const rejected = await service.executeRadare2Command({
      path,
      command: "i",
      command_timeout_ms,
    });
    expect(rejected.ok).toBe(false);
    if (!rejected.ok) expect(rejected.error._tag).toBe("AnalysisInputError");
  }
});

it("preserves raw byte counts when cancellation rejects invalid UTF-8 output", async () => {
  const directory = await createTestTempDirectory(
    "rea-radare2-abort-invalid-utf8-",
  );
  const path = join(directory, "fixture.bin");
  await writeFile(path, "fixture");
  const controller = new AbortController();
  const service = new ReverseEngineeringService({
    runOwned: async () => {
      controller.abort();
      throw ownedFailure(
        "cancelled",
        ownedOutput("�", "€", {
          stdout: { text: "�", bytes: 1, observedBytes: 1 },
          exitCode: null,
        }),
        { cancellation: { reason: controller.signal.reason } },
      );
    },
  });

  const result = await service.executeRadare2Command(
    { path, command: "iI" },
    { signal: controller.signal },
  );
  expect(result.ok).toBe(false);
  if (!result.ok) {
    expect(result.error._tag).toBe("AnalysisCancelledError");
    expect(result.error.capturedOutput).toMatchObject({
      stdout: "�",
      stderr: "€",
      stdout_bytes: 1,
      stderr_bytes: 3,
    });
  }
});

it("preserves provider facts when cancellation interrupts the post-run digest", async () => {
  const directory = await createTestTempDirectory("rea-radare2-digest-cancel-");
  const path = join(directory, "fixture.bin");
  await writeFile(path, "fixture");
  const controller = new AbortController();
  const service = new ReverseEngineeringService({
    runOwned: async () => {
      controller.abort();
      return ownedOutput("", "", {
        stdout: {
          text: "�",
          bytes: 1,
          observedBytes: 1,
          invalidUtf8: true,
        },
        stderr: {
          text: "�",
          bytes: 1,
          observedBytes: 1,
          invalidUtf8: true,
        },
      });
    },
  });

  const result = await service.executeRadare2Command(
    { path, command: "iI" },
    { signal: controller.signal },
  );
  expect(result.ok).toBe(false);
  if (!result.ok) {
    expect(result.error._tag).toBe("AnalysisCancelledError");
    expect(result.error.capturedOutput).toMatchObject({
      stdout: "�",
      stderr: "�",
      stdout_bytes: 1,
      stderr_bytes: 1,
      exit_code: 0,
      signal: null,
    });
    expect(result.error.partialObservation).toMatchObject({
      normalized_result: {
        stdout: "�",
        exit_code: null,
        completion_status: "unknown",
        artifact_sha256_after: null,
      },
      raw_result: null,
      limitations: expect.arrayContaining([
        expect.stringContaining("cancellation interrupted the digest"),
      ]),
    });
  }
});

describe("Radare2 command service", () => {
  it("returns radare2 evidence for a successful command", async () => {
    const directory = await createTestTempDirectory("rea-radare2-happy-");
    const path = join(directory, "fixture.bin");
    await writeFile(path, "fixture");
    const service = new ReverseEngineeringService({
      runOwned: async () => ownedOutput("bin info"),
    });

    const result = await service.executeRadare2Command({
      path,
      command: "ij",
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value.provider.id).toBe("radare2");
    expect(result.value.normalized_result).toMatchObject({
      stdout: "bin info",
      stderr: "",
      exit_code: 0,
      completion_status: "complete",
    });
    expect(result.value.limitations.join(" ")).toContain(
      "not bound to Evidence",
    );
  });

  it("rejects multiline Radare2 command input before launching the provider", async () => {
    const directory = await createTestTempDirectory("rea-radare2-input-");
    const path = join(directory, "fixture.bin");
    await writeFile(path, "fixture");
    let invoked = false;
    const service = new ReverseEngineeringService({
      runOwned: async () => {
        invoked = true;
        return ownedOutput();
      },
    });

    const result = await service.executeRadare2Command({
      path,
      command: "ij\nq",
    });
    expect(result.ok).toBe(false);
    expect(invoked).toBe(false);
    if (!result.ok) expect(result.error._tag).toBe("AnalysisInputError");
  });
});

describe("radiff2 comparison service", () => {
  it("returns radiff2 evidence for a function-level comparison", async () => {
    const directory = await createTestTempDirectory("rea-radiff2-");
    const pathA = join(directory, "a.bin");
    const pathB = join(directory, "b.bin");
    await writeFile(pathA, "fixture-a");
    await writeFile(pathB, "fixture-b");
    const service = new ReverseEngineeringService({
      runOwned: async () => ownedOutput('[{"match":"MATCH"}]'),
    });

    const result = await service.compareWithRadiff2({
      path_a: pathA,
      path_b: pathB,
      operation: "functions",
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value.provider.id).toBe("radiff2");
    expect(result.value.normalized_result).toMatchObject({
      stdout: '[{"match":"MATCH"}]',
      exit_code: 0,
      completion_status: "complete",
    });
  });

  it("names path_a when the first artifact cannot be read", async () => {
    const directory = await createTestTempDirectory("rea-radiff2-path-a-");
    const service = new ReverseEngineeringService({
      runOwned: async () => {
        throw new Error("A missing first artifact must refuse before launch");
      },
    });
    const result = await service.compareWithRadiff2({
      path_a: join(directory, "missing-a.bin"),
      path_b: join(directory, "missing-b.bin"),
      operation: "functions",
    });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error).toBeInstanceOf(AnalysisInputError);
    if (!(result.error instanceof AnalysisInputError)) return;
    expect(result.error.issues).toEqual([
      expect.objectContaining({ path: ["path_a"], reason: "invalid_value" }),
    ]);
    expect(projectAnalysisError(result.error)).toMatchObject({
      details: {
        issues: [expect.objectContaining({ path: ["path_a"] })],
      },
    });
  });

  it("rejects an unknown operation before launching the provider", async () => {
    let invoked = false;
    const service = new ReverseEngineeringService({
      runOwned: async () => {
        invoked = true;
        return ownedOutput();
      },
    });
    const result = await service.compareWithRadiff2({
      path_a: "/tmp/a",
      path_b: "/tmp/b",
      operation: "unknown" as "functions",
    });
    expect(result.ok).toBe(false);
    expect(invoked).toBe(false);
  });
});
