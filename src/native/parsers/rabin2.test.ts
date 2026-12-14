import { expect, it } from "vitest";

import { parseRabin2Capture } from "./rabin2.js";

it("retains native command capture when shared rabin2 parsing rejects records", () => {
  const capture = {
    tool: "rabin2",
    executable: "/usr/bin/rabin2",
    executableSha256: "1".repeat(64),
    toolVersion: null,
    versionReason: null,
    arguments: ["-Aj", "/fixture/fat"],
    stdout: "Fat header in: /fixture/fat\n",
    stderr: "rabin2 emitted no slice rows",
    stdoutBytes: 28,
    stderrBytes: 26,
    exitCode: 0,
    signal: null,
  };
  const parsed = parseRabin2Capture(capture, "inspect_macho");
  expect(parsed).toMatchObject({
    ok: false,
    error: {
      operation: "inspect_macho",
      cause: expect.objectContaining({
        _tag: "ParseFailureError",
        failure: {
          kind: "malformed",
          format: "rabin2-output",
          detail: "Expected JSON from rabin2 -Aj",
        },
      }),
      capturedOutput: {
        stdout: capture.stdout,
        stderr: capture.stderr,
        stdout_bytes: capture.stdoutBytes,
        stderr_bytes: capture.stderrBytes,
        exit_code: 0,
        signal: null,
      },
    },
  });
});
