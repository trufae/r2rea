import { access } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const releaseDependencyIsAvailable = async () => {
  try {
    await access(join(root, "src"));
    await access(join(root, "node_modules", "release-please", "package.json"));
    return true;
  } catch (cause) {
    if (
      typeof cause === "object" &&
      cause !== null &&
      "code" in cause &&
      cause.code === "ENOENT"
    )
      return false;
    throw cause;
  }
};

// Runtime and type checking must both see the patched release dependency.
// Published installs omit source and development dependencies.
if (await releaseDependencyIsAvailable()) {
  const { applyReleasePleasePatch } =
    await import("./lib/release-proposal.mjs");
  await applyReleasePleasePatch();
}
