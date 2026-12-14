import { chmod, mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { supportedClients } from "../dist/application/SupportedClients.js";
import { packageVerifierHomeEnvironment } from "./verify-package-home.mjs";

/** Create an isolated prefix, fake PATH, client configs, and environment. */
export async function verifyPackageEnvironment({ workspace, evidenceRoot }) {
  const prefix = join(workspace, "prefix");
  const home = join(workspace, "home");
  const fakeBin = join(workspace, "bin");
  await mkdir(fakeBin, { recursive: true });
  await mkdir(evidenceRoot, { recursive: true });
  const brew = join(fakeBin, "brew");
  const swVers = join(fakeBin, "sw_vers");
  const npx = join(fakeBin, "npx");
  const radare2 = join(fakeBin, "radare2");
  const npxLog = join(workspace, "npx.log");
  await writeFile(
    brew,
    '#!/bin/sh\nif [ "$1" = "--prefix" ]; then echo /fake/cask; fi\nexit 0\n',
  );
  await writeFile(swVers, "#!/bin/sh\necho 14.5\n");
  await writeFile(
    npx,
    '#!/bin/sh\nexec "$REA_VERIFY_NODE" "$REA_VERIFY_NPX_SCRIPT" "$@"\n',
  );
  // Setup checks that the selected engine is ready. Real engine calls have a separate lane.
  await writeFile(
    radare2,
    '#!/bin/sh\ncase "$*" in -v|-version) echo "radare2 6.2.7";; *) exit 1;; esac\n',
  );
  await Promise.all([
    chmod(brew, 0o755),
    chmod(swVers, 0o755),
    chmod(npx, 0o755),
    chmod(radare2, 0o755),
  ]);
  const claudeDir = supportedClients(home, process.platform, {}).find(
    ({ name }) => name === "claude_desktop",
  )?.markerPath;
  if (claudeDir === undefined)
    throw new Error("Claude Desktop fixture has no configuration directory");
  const homeEnvironment = packageVerifierHomeEnvironment(home);
  const cursorDir = join(home, ".cursor");
  await Promise.all([
    mkdir(claudeDir, { recursive: true }),
    mkdir(homeEnvironment.CODEX_HOME, { recursive: true }),
    mkdir(cursorDir, { recursive: true }),
  ]);
  const claudeConfig = join(claudeDir, "claude_desktop_config.json");
  const codexConfig = join(homeEnvironment.CODEX_HOME, "config.toml");
  const codexTarget = join(home, "managed-codex.toml");
  const cursorConfig = join(cursorDir, "mcp.json");
  const cursorTarget = join(home, "managed-cursor.json");
  await writeFile(claudeConfig, '{"existing":true}\n');
  await writeFile(codexTarget, 'model = "gpt-5"\n');
  await writeFile(cursorTarget, '{"existing":true}\n');
  await symlink(codexTarget, codexConfig);
  await symlink(cursorTarget, cursorConfig);
  const environment = {
    ...process.env,
    ...homeEnvironment,
    QWEN_HOME: undefined,
    OPENCODE_CONFIG: undefined,
    OPENCODE_CONFIG_DIR: undefined,
    GEMINI_CLI_HOME: undefined,
    GEMINI_CLI_SYSTEM_SETTINGS_PATH: undefined,
    GEMINI_CLI_SYSTEM_DEFAULTS_PATH: undefined,
    PATH: `${fakeBin}:${process.env.PATH ?? ""}`,
    REA_ANALYSIS_PROVIDER: "auto",
    REA_R2_COMMAND: radare2,
    REA_TARGET_PATH: undefined,
    REA_NPX_LOG: npxLog,
    REA_VERIFY_NODE: process.execPath,
    REA_VERIFY_NPX_SCRIPT: fileURLToPath(
      new URL("./lib/verify-package-runner-fixture.mjs", import.meta.url),
    ),
  };
  return {
    prefix,
    home,
    npxLog,
    claudeConfig,
    codexConfig,
    codexTarget,
    cursorConfig,
    cursorTarget,
    environment,
  };
}
