import { AnalysisOutputError } from "../../domain/analysisErrorCore.js";
import { err, type Result } from "../../domain/result.js";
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
  const capturedOutput = {
    stdout: capture.stdout,
    stderr: capture.stderr,
    truncated: false,
    stdout_bytes: capture.stdoutBytes,
    stderr_bytes: capture.stderrBytes,
    exit_code: capture.exitCode,
    signal: capture.signal,
  };
  return err(
    new AnalysisOutputError(
      operation,
      "rabin2 did not produce readable architecture records",
      {
        cause: parsed.error,
        capturedOutput,
      },
    ),
  );
};
