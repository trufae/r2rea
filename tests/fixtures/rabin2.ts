import { parseRabin2OutputResult } from "../../src/domain/apple/rabin2.js";

/** Unwrap the production parser boundary for fixture setup and error assertions. */
export const parseRabin2Fixture = (output: string) => {
  const parsed = parseRabin2OutputResult(output);
  if (!parsed.ok) throw parsed.error;
  return parsed.value;
};

export const thinArm64Bins = JSON.stringify({
  bins: [{ arch: "arm", bits: 64, machine: "all", offset: 0, size: 4096 }],
});

/** Match the offsets chosen by fatImage for its 4 KiB aligned payloads. */
export const fatBins = (
  slices: readonly {
    cpu: { type: number; subtype: number };
    bytes: Uint8Array;
  }[],
) => {
  let offset = 4096;
  return JSON.stringify({
    bins: slices.map(({ cpu, bytes }) => {
      const row = {
        arch: cpu.type === 0x1000007 ? "x86" : "arm",
        bits: 64,
        cpu_type: cpu.type,
        cpu_subtype: cpu.subtype,
        offset,
        size: bytes.length,
        align_exponent: 12,
        hidden: false,
      };
      offset += Math.ceil(bytes.length / 4096) * 4096;
      return row;
    }),
  });
};
