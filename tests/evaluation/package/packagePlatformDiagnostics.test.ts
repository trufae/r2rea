import { expect, it } from "vitest";
import { verifyPackagePlatform } from "../../../scripts/verify-package-platform.mjs";

const inspect = (stdout: string, exit_code = 0, output_truncated = false) =>
  verifyPackagePlatform({
    cli: "r2rea",
    environment: {},
    commands: {
      run: async (_cli, args) => {
        expect(args).toEqual([
          "inspect-with-radare2",
          process.execPath,
          "file_headers",
          "--json",
        ]);
        return JSON.stringify({
          provider: { id: "radare2" },
          normalized_result: { stdout, exit_code, output_truncated },
        });
      },
    },
  });

it("checks radare2 file headers and rejects failed or partial observations", async () => {
  const valid = JSON.stringify({ arch: "arm" });
  await expect(inspect(valid)).resolves.toBeUndefined();
  const unidentified =
    "Packaged radare2 inspection did not identify the host executable";
  await expect(inspect("{}")).rejects.toThrow(unidentified);
  await expect(inspect(valid, 1)).rejects.toThrow(unidentified);
  await expect(inspect(valid, 0, true)).rejects.toThrow(unidentified);
});
