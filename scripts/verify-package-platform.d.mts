import type { PackageVerifierCommands } from "./lib/package-command-owner.mjs";

/** Run platform-specific packaged analysis checks. */
export function verifyPackagePlatform(input: {
  readonly commands: Pick<PackageVerifierCommands, "run">;
  readonly cli: string;
  readonly environment: Readonly<Record<string, string | undefined>>;
}): Promise<void>;
