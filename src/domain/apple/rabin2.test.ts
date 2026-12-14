import { expect, it } from "vitest";
import { parseRabin2OutputResult } from "./rabin2.js";

const bin = {
  arch: "arm",
  bits: 64,
  machine: "arm64e",
  offset: 16384,
  size: 8192,
};
it("distinguishes ARM subtypes, ABI versions and hidden entries by numeric identity", () => {
  const bins = [0x80000002, 0x81000002, 0x8000000c].map((cpu_subtype, i) => ({
    ...bin,
    offset: (i + 1) * 16384,
    cpu_type: 0x100000c,
    cpu_subtype,
    align_exponent: 14,
    hidden: i === 2,
  }));
  expect(parseRabin2OutputResult(JSON.stringify({ bins }))).toMatchObject({
    ok: true,
    value: {
      format: "fat",
      architectures: [
        {
          name: "arm64e",
          hidden: false,
          cpu_subtype_code: 0x80000002,
          alignment: 16384,
        },
        { name: "arm64e.v1", hidden: false, cpu_subtype_base: 2 },
        { name: "arm64e.x1", hidden: true, cpu_subtype_base: 12 },
      ],
    },
  });
});
it("keeps coordinates from an older rabin2 without manufacturing CPU codes", () => {
  expect(
    parseRabin2OutputResult(JSON.stringify({ bins: [bin] })),
  ).toMatchObject({
    ok: true,
    value: {
      format: "fat",
      architectures: [
        {
          name: "arm64e",
          file_offset: 16384,
          size: 8192,
          cpu_type_code: null,
          cpu_subtype_code: null,
          alignment: null,
          limitations: [
            expect.stringContaining("omitted numeric CPU identity"),
          ],
        },
      ],
    },
  });
});
it.each(
  [
    [],
    [{ ...bin, size: 0 }],
    [{ ...bin, offset: -1 }],
    [{ ...bin, offset: Number.MAX_SAFE_INTEGER }],
    [{ ...bin, cpu_type: 12 }],
    [{ ...bin, cpu_type: 12, cpu_subtype: 2 ** 32 }],
    [{ ...bin, hidden: "true" }],
  ].map((bins) => ({ bins })),
)("rejects malformed or inexact architecture records %#", ({ bins }) => {
  expect(parseRabin2OutputResult(JSON.stringify({ bins }))).toMatchObject({
    ok: false,
    error: { failure: { kind: "malformed" } },
  });
});
