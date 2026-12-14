import { expect, it } from "vitest";
import {
  assertSelectedMachoSlice,
  resolveSelectedMachoSlice,
} from "./NativeMachoSelectedSlice.js";
import type { MachoCommandNames } from "../domain/apple/machoCommandNames.js";
import { parseRabin2OutputResult } from "../domain/apple/rabin2.js";

it("binds the rabin2 row to one FAT entry and its selected thin header", async () => {
  const bytes = Buffer.alloc(256);
  bytes.writeUInt32BE(0xcafebabe, 0);
  bytes.writeUInt32BE(2, 4);
  for (const [index, subtype, offset] of [
    [0, 1, 64],
    [1, 0, 128],
  ] as const) {
    const at = 8 + index * 20;
    bytes.writeUInt32BE(0x0100000c, at);
    bytes.writeUInt32BE(subtype, at + 4);
    bytes.writeUInt32BE(offset, at + 8);
    bytes.writeUInt32BE(64, at + 12);
    bytes.writeUInt32BE(4, at + 16);
  }
  const parsed = parseRabin2OutputResult(
    JSON.stringify({
      bins: [1, 0].map((cpu_subtype, index) => ({
        arch: "arm",
        bits: 64,
        cpu_type: 0x100000c,
        cpu_subtype,
        offset: 64 + index * 64,
        size: 64,
        align_exponent: 4,
        hidden: false,
      })),
    }),
  );
  if (!parsed.ok) throw parsed.error;
  const rabin2 = parsed.value;
  const source = {
    bytes: bytes.length,
    readSlice: async (
      _start: number,
      _size: number,
      offset: number,
      length: number,
    ) => bytes.subarray(offset, offset + length),
  };
  const binary: MachoCommandNames = {
    sliceSize: 64,
    header: {
      wide: true,
      littleEndian: true,
      cpuType: 0x0100000c,
      cpuSubtype: 0,
      fileType: 2,
      flags: 0,
    },
    commands: [],
  };
  const selected = rabin2.architectures[1]!;
  const resolved = await resolveSelectedMachoSlice(source, selected, 2);
  expect(() =>
    assertSelectedMachoSlice(source, resolved, binary),
  ).not.toThrow();
  expect(() =>
    assertSelectedMachoSlice(source, resolved, {
      ...binary,
      header: { ...binary.header, cpuSubtype: 1 },
    }),
  ).toThrow("disagrees");
  await expect(
    resolveSelectedMachoSlice(source, selected, 1),
  ).rejects.toMatchObject({
    message: "Mach-O FAT slice records exceed the selected-slice table budget",
    failure: {
      kind: "limit",
      limit: { name: "macho_fat_slice_records", maximum: 1 },
    },
  });
  const missingRange = { ...selected, file_offset: null, size: null };
  await expect(
    resolveSelectedMachoSlice(source, missingRange, 2),
  ).resolves.toMatchObject({ offset: 128, size: 64 });
  await expect(
    resolveSelectedMachoSlice(source, { ...missingRange, file_offset: 64 }, 2),
  ).rejects.toThrow("exactly one FAT entry");
  await expect(
    resolveSelectedMachoSlice(
      source,
      { ...missingRange, cpu_type_code: null },
      2,
    ),
  ).rejects.toThrow("CPU identity is unavailable");
  // A file that ends inside the table it declares is cut short, measured
  // against the file's own size.
  await expect(
    resolveSelectedMachoSlice({ ...source, bytes: 40 }, selected, 2),
  ).rejects.toMatchObject({
    failure: {
      kind: "truncated",
      format: "macho",
      extent: { availableBytes: 40, requiredBytes: 48 },
    },
  });
  bytes.writeUInt32BE(0, 12);
  await expect(
    resolveSelectedMachoSlice(source, missingRange, 2),
  ).rejects.toThrow("exactly one FAT entry");
  bytes.writeUInt32BE(1, 12);
  bytes.writeUInt32BE(128, 16);
  await expect(
    resolveSelectedMachoSlice(source, selected, 2),
  ).rejects.toMatchObject({
    failure: {
      kind: "malformed",
      format: "macho",
      detail: "Selected Mach-O slice overlaps another FAT entry",
    },
  });
});
