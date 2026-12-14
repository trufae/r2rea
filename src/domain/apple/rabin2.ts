import { z } from "zod";
import { err, ok, type Result } from "../result.js";
import { parseJsonWithDuplicatePolicy } from "../jsonDuplicateMember.js";
import { malformedInput, type ParseFailureError } from "../parseFailure.js";
import {
  machoArchitectureName,
  machoCpuSubtypeBase,
  machoKnownArm32Subtype,
} from "./machoCpuIdentity.js";

const uint32 = z.int().min(0).max(0xffffffff);
const rowSchema = z.object({
  arch: z.string().min(1),
  bits: z.int().positive(),
  machine: z.string().optional(),
  offset: z.int().nonnegative().optional(),
  size: z.int().positive().optional(),
  cpu_type: uint32.optional(),
  cpu_subtype: uint32.optional(),
  align_exponent: uint32.optional(),
  hidden: z.boolean().optional(),
});
const architectureList = z.object({ bins: z.array(rowSchema).min(1) });
type Bin = z.output<typeof rowSchema>;

/** Keep tool spellings separate from numeric CPU identity. Older rabin2
 * builds supply only the machine label and physical range. */
const sliceName = (bin: Bin): string => {
  const { arch, bits, machine, cpu_type: type, cpu_subtype: subtype } = bin;
  if (type !== undefined && subtype !== undefined) {
    if (type === 12) return machoKnownArm32Subtype(subtype) ?? "arm";
    if (type === 18) return "ppc";
    if (type === 0x1000012) return "ppc64";
    const name = machoArchitectureName(type, subtype);
    // mach/machine.h encodes the arm64e pointer authentication ABI in bits 24..27.
    if (name === "arm64e" && (subtype & 0x80000000) !== 0) {
      const version = (subtype >>> 24) & 0xf;
      if (version !== 0) return `arm64e.v${version}`;
    }
    return name;
  }
  if (arch === "x86")
    return bits === 64
      ? machine === "x86_64h"
        ? "x86_64h"
        : "x86_64"
      : "i386";
  if (arch === "arm" && bits === 64)
    return machine && /^arm64(?:v8|e(?:\.x1)?)$/u.test(machine)
      ? machine
      : "arm64";
  if (arch === "arm")
    return machine && /^v\d+[a-z]*$/u.test(machine) ? "arm" + machine : "arm";
  return arch === "ppc" && bits === 64 ? "ppc64" : arch;
};

export interface Rabin2Architecture {
  readonly name: string;
  readonly hidden: boolean;
  readonly cpu_type: string | null;
  readonly cpu_subtype: string | null;
  readonly cpu_type_code: number | null;
  readonly cpu_subtype_code: number | null;
  readonly cpu_subtype_base: number | null;
  readonly file_offset: number | null;
  readonly size: number | null;
  readonly alignment: number | null;
  readonly limitations: readonly string[];
}
export interface Rabin2Output {
  readonly format: "thin" | "fat";
  readonly architectures: Rabin2Architecture[];
}

export const rabin2DescribesCpu = (
  row: Rabin2Architecture,
  type: number | null,
  subtype: number | null,
): boolean =>
  (type === null || row.cpu_type_code === null || type === row.cpu_type_code) &&
  (subtype === null ||
    row.cpu_subtype_code === null ||
    subtype === row.cpu_subtype_code);

export const parseRabin2OutputResult = (
  output: string,
): Result<Rabin2Output, ParseFailureError<"malformed">> => {
  // rabin2 owns the object shape; a repeated member keeps its last value.
  const decoded = parseJsonWithDuplicatePolicy(output, "last-wins");
  if (!decoded.ok)
    return err(
      malformedInput("rabin2-output", "Expected JSON from rabin2 -Aj", {
        cause: decoded.cause,
      }),
    );
  const data: unknown = decoded.value;
  const parsed = architectureList.safeParse(data);
  if (!parsed.success)
    return err(
      malformedInput(
        "rabin2-output",
        "Expected one or more valid rabin2 architecture records",
        { cause: parsed.error },
      ),
    );
  const bins = parsed.data.bins;
  const fat =
    bins.length > 1 ||
    (bins[0]?.offset ?? 0) !== 0 ||
    bins[0]?.hidden !== undefined;
  const architectures: Rabin2Architecture[] = [];
  for (const bin of bins) {
    if (
      (bin.offset !== undefined &&
        bin.size !== undefined &&
        !Number.isSafeInteger(bin.offset + bin.size)) ||
      (bin.cpu_type === undefined) !== (bin.cpu_subtype === undefined)
    )
      return err(
        malformedInput(
          "rabin2-output",
          "Invalid slice range or incomplete CPU identity",
        ),
      );
    const limitations: string[] = [];
    if (fat && bin.cpu_type === undefined)
      limitations.push(
        "This rabin2 build omitted numeric CPU identity. Check the FAT header for subtype and capability bits.",
      );
    if (bin.align_exponent !== undefined && bin.align_exponent > 52)
      limitations.push(
        `The FAT alignment of 2^${bin.align_exponent} bytes exceeds the exact integer range.`,
      );
    architectures.push({
      name: sliceName(bin),
      hidden: bin.hidden ?? false,
      cpu_type: bin.cpu_type?.toString() ?? null,
      cpu_subtype: bin.cpu_subtype?.toString() ?? null,
      cpu_type_code: bin.cpu_type ?? null,
      cpu_subtype_code: bin.cpu_subtype ?? null,
      cpu_subtype_base:
        bin.cpu_subtype === undefined
          ? null
          : machoCpuSubtypeBase(bin.cpu_subtype),
      file_offset: bin.offset ?? null,
      size: bin.size ?? null,
      alignment:
        bin.align_exponent !== undefined && bin.align_exponent <= 52
          ? 2 ** bin.align_exponent
          : null,
      limitations,
    });
  }
  return ok({
    format: fat ? "fat" : "thin",
    architectures,
  });
};
