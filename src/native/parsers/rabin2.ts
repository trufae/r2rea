import { z } from "zod";
import { nativeMachoCapturedOutput } from "../NativeMachoCommandDiagnostics.js";
import { parseJsonWithDuplicatePolicy } from "../../domain/jsonDuplicateMember.js";
import { AnalysisOutputError } from "../../domain/analysisErrorCore.js";
import { err, ok, type Result } from "../../domain/result.js";
import {
  parseRabin2OutputResult,
  type Rabin2Output,
} from "../../domain/apple/rabin2.js";
import type { NativeCommandCapture } from "../../providers/NativeCommandRunner.js";

/** Translate classified parse failure into native command output failure. */
export const parseRabin2Capture = (
  capture: NativeCommandCapture,
  operation: "inspect_macho" | "list_architectures",
): Result<Rabin2Output, AnalysisOutputError> => {
  const parsed = parseRabin2OutputResult(capture.stdout);
  if (parsed.ok) return parsed;
  return err(
    new AnalysisOutputError(
      operation,
      "rabin2 did not produce readable architecture records",
      {
        cause: parsed.error,
        capturedOutput: nativeMachoCapturedOutput(capture),
      },
    ),
  );
};

const symbol = z.object({
  name: z.string(),
  rawname: z.string().optional(),
  bind: z.string().optional(),
});
const machoInventory = z.object({
  subbin: z
    .object({ offset: z.int().nonnegative(), size: z.int().positive() })
    .optional(),
  signature: z
    .object({
      uuid: z
        .string()
        .regex(/^[a-f0-9]{32}$/iu)
        .optional(),
    })
    .optional(),
  imports: z.array(symbol.extend({ libname: z.string().optional() })),
  exports: z.array(symbol.extend({ vaddr: z.number().optional() })),
});
export type Rabin2MachoInventory = z.infer<typeof machoInventory>;

/** Require a matching range so older rabin2 versions cannot silently return the default slice. */
export const parseRabin2Macho = (
  capture: NativeCommandCapture,
  slice: { readonly offset: number; readonly size: number | null },
): Result<Rabin2MachoInventory, AnalysisOutputError> => {
  // rabin2 owns the object shape; a repeated member keeps its last value.
  const decoded = parseJsonWithDuplicatePolicy(capture.stdout, "last-wins");
  if (!decoded.ok)
    return err(
      new AnalysisOutputError(
        "inspect_macho",
        "Invalid rabin2 Mach-O inventory JSON",
        {
          cause: decoded.cause,
          capturedOutput: nativeMachoCapturedOutput(capture),
        },
      ),
    );
  const data: unknown = decoded.value;
  const parsed = machoInventory.safeParse(data);
  if (!parsed.success)
    return err(
      new AnalysisOutputError(
        "inspect_macho",
        "Invalid rabin2 Mach-O inventory",
        {
          cause: parsed.error,
          capturedOutput: nativeMachoCapturedOutput(capture),
        },
      ),
    );
  const observed = parsed.data.subbin;
  if (
    slice.size === null
      ? observed !== undefined
      : observed?.offset !== slice.offset || observed.size !== slice.size
  )
    return err(
      new AnalysisOutputError(
        "inspect_macho",
        "rabin2 did not confirm the requested Mach-O slice range. Use a radare2 build with rabin2 -f @offset support.",
        { capturedOutput: nativeMachoCapturedOutput(capture) },
      ),
    );
  return ok(parsed.data);
};
