import { relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { AGENTENV_BRIDGE_SOURCES } from "../src/desktop/AgentEnvBridgeSources.ts";

const root = fileURLToPath(new URL("../", import.meta.url));
const packedAgentEnvSources = Object.values(AGENTENV_BRIDGE_SOURCES).map(
  (url) => `package/${relative(root, fileURLToPath(url)).split(sep).join("/")}`,
);

/** Check shipped bridge files; real-provider lanes verify runtime behavior. */
export async function verifyPackedBridge({ packedFiles }) {
  if (
    packedFiles.some(
      (path) => path.includes("__pycache__") || path.endsWith(".pyc"),
    )
  ) {
    throw new Error("package contained generated Python bytecode");
  }
  for (const path of packedAgentEnvSources) {
    if (!packedFiles.includes(path)) throw new Error(`package omitted ${path}`);
  }
}
