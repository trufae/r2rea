import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { buffer } from "node:stream/consumers";

import { describe, expect, it, onTestFinished } from "vitest";

import { createTestTempDirectory } from "../../../fixtures/temporaryDirectory.js";

import { MachOSliceArtifactReader } from "../../../../src/artifacts/MachOSliceArtifactReader.js";
import {
  CPU,
  fatImage,
  machoImage,
} from "../../../../src/artifacts/apple/MachoImage.fixture.js";
import { ok } from "../../../../src/domain/result.js";
import type { NativeCommandRunner } from "../../../../src/providers/NativeCommandRunner.js";

describe("artifact Mach-O slices", () => {
  it("rejects rabin2 slice sizes that exceed the observed artifact bytes", async () => {
    const root = await createTestTempDirectory("rea-slices-short-");
    const binary = join(root, "fat");
    await writeFile(binary, Buffer.from("0123456789"));
    const runner: NativeCommandRunner = {
      run: () =>
        Promise.resolve(
          ok({
            tool: "rabin2",
            executable: "/usr/bin/rabin2",
            executableSha256: "1".repeat(64),
            toolVersion: null,
            versionReason: "fixture",
            arguments: ["-Aj", binary],
            stdout: JSON.stringify({
              bins: [
                {
                  arch: "arm",
                  bits: 64,
                  cpu_type: 16777228,
                  cpu_subtype: 0,
                  offset: 0,
                  size: 100,
                  align_exponent: 2,
                  hidden: false,
                },
              ],
            }),
            stderr: "",
            stdoutBytes: 1,
            stderrBytes: 0,
            exitCode: 0,
            signal: null,
          }),
        ),
    };
    const reader = new MachOSliceArtifactReader(binary, {}, runner);
    onTestFinished(() => reader.close());
    const enumerate = async (): Promise<void> => {
      for await (const _entry of reader.entries()) {
        // Enumeration must reject out-of-bounds rabin2 metadata before yielding.
      }
    };
    await expect(enumerate()).rejects.toMatchObject({ reason: "integrity" });
  });

  it("uses rabin2 metadata to read universal slice ranges", async () => {
    const root = await createTestTempDirectory("rea-slices-");
    const binary = join(root, "fat");
    const x86 = machoImage({ cpu: CPU.x86_64 });
    const arm = machoImage({ cpu: CPU.arm64 });
    const image = fatImage([
      { cpu: CPU.x86_64, bytes: x86 },
      { cpu: CPU.arm64, bytes: arm },
    ]);
    await writeFile(binary, image);
    const runner: NativeCommandRunner = {
      run: () =>
        Promise.resolve(
          ok({
            tool: "rabin2",
            executable: "/usr/bin/rabin2",
            executableSha256: "1".repeat(64),
            toolVersion: null,
            versionReason: "fixture",
            arguments: ["-Aj", binary],
            stdout: JSON.stringify({
              bins: [
                {
                  arch: "x86",
                  bits: 64,
                  cpu_type: 16777223,
                  cpu_subtype: 3,
                  offset: 4096,
                  size: x86.length,
                  align_exponent: 12,
                  hidden: false,
                },
                {
                  arch: "arm",
                  bits: 64,
                  cpu_type: 16777228,
                  cpu_subtype: 0,
                  offset: 8192,
                  size: arm.length,
                  align_exponent: 12,
                  hidden: false,
                },
              ],
            }),
            stderr: "",
            stdoutBytes: 1,
            stderrBytes: 0,
            exitCode: 0,
            signal: null,
          }),
        ),
    };
    const reader = new MachOSliceArtifactReader(binary, {}, runner);
    onTestFinished(() => reader.close());
    const entries = [];
    for await (const entry of reader.entries()) entries.push(entry);
    expect(entries).toHaveLength(2);
    const firstEntry = entries[0];
    const secondEntry = entries[1];
    if (firstEntry === undefined || secondEntry === undefined)
      throw new Error("Expected both universal Mach-O slice entries");
    expect(secondEntry).toMatchObject({
      path: "slices/arm64",
      byteOffset: 8192,
      declaredSize: arm.length,
    });
    for (const adapterKey of ["0x2000:8", "1e3:8", " 8192 :8"])
      await expect(
        reader.open({ ...secondEntry, adapterKey }),
      ).rejects.toMatchObject({ reason: "integrity" });
    await expect(
      reader.open({ ...secondEntry, adapterKey: firstEntry.adapterKey }),
    ).rejects.toMatchObject({ reason: "integrity" });
    await expect(
      reader.open({ ...secondEntry, path: firstEntry.path }),
    ).rejects.toMatchObject({ reason: "integrity" });
    await expect(
      reader.open({ ...secondEntry, byteOffset: firstEntry.byteOffset }),
    ).rejects.toMatchObject({ reason: "integrity" });
    await expect(
      reader.open({ ...secondEntry, declaredSize: arm.length + 1 }),
    ).rejects.toMatchObject({ reason: "integrity" });
    const originalKey = secondEntry.adapterKey;
    Reflect.set(secondEntry, "adapterKey", firstEntry.adapterKey);
    await expect(reader.open(secondEntry)).rejects.toMatchObject({
      reason: "integrity",
    });
    Reflect.set(secondEntry, "adapterKey", originalKey);
    const stream = await reader.open({ ...secondEntry });
    expect(Buffer.compare(await buffer(stream), Buffer.from(arm))).toBe(0);
    expect(reader.provenance()).toEqual([
      expect.objectContaining({ tool: "rabin2", effects: ["read"] }),
    ]);
    const provenance = reader.provenance();
    if (provenance[0] !== undefined)
      Reflect.set(provenance[0], "tool", "forged");
    expect(reader.provenance()[0]?.tool).toBe("rabin2");
  });
});

describe("artifact Mach-O slice coverage", () => {
  const x86 = machoImage({ cpu: CPU.x86_64 });
  const arm = machoImage({ cpu: CPU.arm64 });
  const coverageOf = async (bytes: Uint8Array, armOffset = 8192) => {
    const root = await createTestTempDirectory("rea-slices-coverage-");
    const binary = join(root, "fat");
    await writeFile(binary, bytes);
    const runner: NativeCommandRunner = {
      run: () =>
        Promise.resolve(
          ok({
            tool: "rabin2",
            executable: "/usr/bin/rabin2",
            executableSha256: "1".repeat(64),
            toolVersion: null,
            versionReason: "fixture",
            arguments: ["-Aj", binary],
            stdout: JSON.stringify({
              bins: [
                {
                  arch: "x86",
                  bits: 64,
                  cpu_type: 16777223,
                  cpu_subtype: 3,
                  offset: 4096,
                  size: x86.length,
                  align_exponent: 12,
                  hidden: false,
                },
                {
                  arch: "arm",
                  bits: 64,
                  cpu_type: 16777228,
                  cpu_subtype: 0,
                  offset: armOffset,
                  size: arm.length,
                  align_exponent: 12,
                  hidden: false,
                },
              ],
            }),
            stderr: "",
            stdoutBytes: 1,
            stderrBytes: 0,
            exitCode: 0,
            signal: null,
          }),
        ),
    };
    const reader = new MachOSliceArtifactReader(binary, {}, runner);
    onTestFinished(() => reader.close());
    const coverage: { status: string; limitations: readonly string[] }[] = [];
    const paths: string[] = [];
    for await (const entry of reader.entries(undefined, {
      onCoverage: (observed) => coverage.push(observed),
    }))
      paths.push(entry.path);
    expect(paths).toEqual(["slices/x86_64", "slices/arm64"]);
    return coverage;
  };
  const unaccounted = (bytes: number, first: number): string =>
    `${String(bytes)} byte(s) in 1 range(s), the first at offset ${String(first)}, lie outside the FAT table, every slice and its alignment padding and were not exposed as entries.`;
  const image = fatImage([
    { cpu: CPU.x86_64, bytes: x86 },
    { cpu: CPU.arm64, bytes: arm },
  ]);

  it("is complete when only alignment padding separates the table and slices", async () => {
    expect(await coverageOf(image)).toEqual([
      { status: "complete", limitations: [] },
    ]);
  });

  it("stays unknown when bytes follow the last slice", async () => {
    expect(
      await coverageOf(Buffer.concat([image, Buffer.from("appended")])),
    ).toEqual([
      { status: "unknown", limitations: [unaccounted(8, image.length)] },
    ]);
  });

  it("stays unknown when a slice starts past the padding its alignment needs", async () => {
    // The arm64 slice could start at 8192; a page of unexplained bytes precedes it.
    const moved = Buffer.alloc(12288 + arm.length);
    moved.set(image.subarray(0, 8192));
    moved.set(arm, 12288);
    moved.writeUInt32BE(12288, 8 + 20 + 8);
    expect(await coverageOf(moved, 12288)).toEqual([
      { status: "unknown", limitations: [unaccounted(4096, 8192)] },
    ]);
  });
});

describe("artifact Mach-O slice integrity", () => {
  it.each([
    ["CPU type", { cpu_type: 16777223 }],
    ["CPU subtype", { cpu_subtype: 2 }],
    ["alignment", { align_exponent: 11 }],
    ["offset", { offset: 4097 }],
  ])(
    "rejects rabin2 %s that disagrees with physical Mach-O facts",
    async (_label, field) => {
      const root = await createTestTempDirectory("rea-slices-mismatch-");
      const binary = join(root, "fat");
      const thin = machoImage({ cpu: CPU.arm64 });
      await writeFile(binary, fatImage([{ cpu: CPU.arm64, bytes: thin }]));
      const details = JSON.stringify({
        bins: [
          {
            arch: "arm",
            bits: 64,
            cpu_type: 16777228,
            cpu_subtype: 0,
            offset: 4096,
            size: thin.length,
            align_exponent: 12,
            hidden: false,
            ...field,
          },
        ],
      });
      const reader = new MachOSliceArtifactReader(
        binary,
        {},
        rabin2Runner(details),
      );
      onTestFinished(() => reader.close());
      await expect(async () => {
        for await (const _entry of reader.entries()) {
          // The structural comparison runs before the reader yields a slice.
        }
      }).rejects.toMatchObject({ reason: "integrity" });
    },
  );

  it("does not trust rabin2 after a malformed structural Mach-O parse", async () => {
    const root = await createTestTempDirectory("rea-slices-malformed-");
    const binary = join(root, "fat");
    const thin = machoImage({ cpu: CPU.arm64 });
    new DataView(thin.buffer).setUint32(16, 1, true);
    const image = fatImage([{ cpu: CPU.arm64, bytes: thin }]);
    await writeFile(binary, image);
    const reader = new MachOSliceArtifactReader(
      binary,
      {},
      rabin2Runner(
        JSON.stringify({
          bins: [
            {
              arch: "arm",
              bits: 64,
              cpu_type: 16777228,
              cpu_subtype: 0,
              offset: 4096,
              size: thin.length,
              align_exponent: 12,
              hidden: false,
            },
          ],
        }),
      ),
    );
    onTestFinished(() => reader.close());
    await expect(async () => {
      for await (const _entry of reader.entries()) {
        // Malformed structural facts must fail before any slice is yielded.
      }
    }).rejects.toMatchObject({
      reason: "integrity",
      integrityCheck: "layout-consistency",
    });
  });

  // #4280: record-and-continue keeps going with REA's FAT parse as the authority.
  const disagreeingRabin2 = async (
    integrity: "fail" | "record-and-continue",
  ) => {
    const root = await createTestTempDirectory("rea-slices-record-");
    const binary = join(root, "fat");
    const x86 = machoImage({ cpu: CPU.x86_64 });
    const arm = machoImage({ cpu: CPU.arm64 });
    await writeFile(
      binary,
      fatImage([
        { cpu: CPU.x86_64, bytes: x86 },
        { cpu: CPU.arm64, bytes: arm },
      ]),
    );
    const reader = new MachOSliceArtifactReader(
      binary,
      {},
      // The arm64 row names a byte offset the FAT table does not.
      rabin2Runner(
        JSON.stringify({
          bins: [
            {
              arch: "x86",
              bits: 64,
              cpu_type: 16777223,
              cpu_subtype: 3,
              offset: 4096,
              size: x86.length,
              align_exponent: 12,
              hidden: false,
            },
            {
              arch: "arm",
              bits: 64,
              cpu_type: 16777228,
              cpu_subtype: 0,
              offset: 8193,
              size: arm.length,
              align_exponent: 12,
              hidden: false,
            },
          ],
        }),
      ),
      undefined,
      integrity,
    );
    onTestFinished(() => reader.close());
    const entries = [];
    const coverage: unknown[] = [];
    for await (const entry of reader.entries(undefined, {
      onCoverage: (observed) => coverage.push(observed),
    }))
      entries.push(entry);
    return { reader, entries, coverage, arm };
  };

  it("fails on a rabin2/FAT disagreement under the default policy", async () => {
    await expect(disagreeingRabin2("fail")).rejects.toMatchObject({
      reason: "integrity",
      integrityCheck: "layout-consistency",
    });
  });

  it("records a rabin2/FAT disagreement and enumerates the FAT slices under record-and-continue", async () => {
    const { reader, entries, coverage, arm } = await disagreeingRabin2(
      "record-and-continue",
    );
    expect(entries.map(({ path, byteOffset }) => [path, byteOffset])).toEqual([
      ["slices/x86_64", 4096],
      ["slices/arm64", 8192],
    ]);
    expect(coverage).toEqual([
      {
        status: "complete",
        limitations: [
          expect.stringMatching(
            /^Integrity limitation: rabin2 slice metadata disagrees with the Mach-O FAT table \(.*arm64.*offset=8193.*\)\. Slices were enumerated from REA's FAT table parse/u,
          ),
        ],
      },
    ]);
    const armEntry = entries[1];
    if (armEntry === undefined) throw new Error("Expected the arm64 slice");
    expect(
      Buffer.compare(
        await buffer(await reader.open(armEntry)),
        Buffer.from(arm),
      ),
    ).toBe(0);
  });
});

describe("artifact Mach-O slices under record-and-continue", () => {
  const recordedEntries = async (
    binaryBytes: Uint8Array,
    rabin2Stdout: string,
  ) => {
    const root = await createTestTempDirectory("rea-slices-record-");
    const binary = join(root, "fat");
    await writeFile(binary, binaryBytes);
    const reader = new MachOSliceArtifactReader(
      binary,
      {},
      rabin2Runner(rabin2Stdout),
      undefined,
      "record-and-continue",
    );
    onTestFinished(() => reader.close());
    const entries = [];
    const coverage: { status: string; limitations: readonly string[] }[] = [];
    for await (const entry of reader.entries(undefined, {
      onCoverage: (observed) => coverage.push(observed),
    }))
      entries.push(entry);
    return { entries, coverage };
  };

  it("names recovered slices by their full CPU identity and keeps the paths distinct", async () => {
    const armv7 = { type: 12, subtype: 9 } as const;
    const armv7s = { type: 12, subtype: 11 } as const;
    const first = machoImage({ cpu: armv7, wide: false });
    const second = machoImage({ cpu: armv7s, wide: false });
    const third = machoImage({ cpu: armv7s, wide: false });
    // Both rabin2 rows name offsets the FAT table does not, so no row matches.
    const { entries } = await recordedEntries(
      fatImage([
        { cpu: armv7, bytes: first },
        { cpu: armv7s, bytes: second },
        { cpu: armv7s, bytes: third },
      ]),
      JSON.stringify({
        bins: [
          {
            arch: "arm",
            bits: 32,
            cpu_type: 12,
            cpu_subtype: 9,
            offset: 4097,
            size: first.length,
            align_exponent: 12,
            hidden: false,
          },
          {
            arch: "arm",
            bits: 32,
            cpu_type: 12,
            cpu_subtype: 11,
            offset: 8193,
            size: second.length,
            align_exponent: 12,
            hidden: false,
          },
          {
            arch: "arm",
            bits: 32,
            cpu_type: 12,
            cpu_subtype: 11,
            offset: 12289,
            size: third.length,
            align_exponent: 12,
            hidden: false,
          },
        ],
      }),
    );
    expect(entries.map(({ path }) => path)).toEqual([
      "slices/armv7",
      "slices/armv7s",
      "slices/armv7s@12288",
    ]);
  });

  it.each([0, 23])(
    "keeps the FAT table when a PowerPC slice needs rabin2 (trailer %i)",
    async (trailerSize) => {
      // FAT32 header and one row, followed immediately by a big-endian MH_OBJECT.
      const words = [
        0xcafebabe, 1, 18, 0, 28, 28, 2, 0xfeedface, 18, 0, 1, 0, 0, 0,
      ];
      const bytes = Buffer.alloc(56 + trailerSize);
      words.forEach((word, index) => bytes.writeUInt32BE(word, index * 4));
      const { entries, coverage } = await recordedEntries(
        bytes,
        JSON.stringify({
          bins: [
            {
              arch: "ppc",
              bits: 32,
              cpu_type: 18,
              cpu_subtype: 0,
              offset: 28,
              size: 28,
              align_exponent: 2,
              hidden: false,
            },
          ],
        }),
      );
      expect(entries.map(({ path }) => path)).toEqual(["slices/ppc"]);
      expect(coverage).toEqual([
        trailerSize === 0
          ? { status: "complete", limitations: [] }
          : {
              status: "unknown",
              limitations: [
                expect.stringContaining(
                  "23 byte(s) in 1 range(s), the first at offset 56",
                ),
              ],
            },
      ]);
    },
  );

  it("distinguishes an unverified prefix from a measured trailer when only rabin2 has ranges", async () => {
    const { coverage } = await recordedEntries(
      new Uint8Array(64),
      JSON.stringify({
        bins: [
          {
            arch: "ppc",
            bits: 32,
            cpu_type: 18,
            cpu_subtype: 0,
            offset: 28,
            size: 28,
            align_exponent: 2,
            hidden: false,
          },
        ],
      }),
    );
    expect(coverage).toEqual([
      {
        status: "unknown",
        limitations: [
          expect.stringContaining("FAT table extent is unknown"),
          expect.stringContaining(
            "8 byte(s) in 1 range(s), the first at offset 56",
          ),
        ],
      },
    ]);
  });
});

const rabin2Runner = (stdout: string): NativeCommandRunner => ({
  run: () =>
    Promise.resolve(
      ok({
        tool: "rabin2",
        executable: "/usr/bin/rabin2",
        executableSha256: "1".repeat(64),
        toolVersion: null,
        versionReason: "fixture",
        arguments: ["-Aj", "fixture"],
        stdout,
        stderr: "",
        stdoutBytes: Buffer.byteLength(stdout),
        stderrBytes: 0,
        exitCode: 0,
        signal: null,
      }),
    ),
});
