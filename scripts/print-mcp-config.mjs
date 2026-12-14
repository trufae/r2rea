#!/usr/bin/env node
/**
 * Print a ready-to-paste MCP server config with absolute paths filled in.
 *
 * Usage:
 *   node scripts/print-mcp-config.mjs /path/to/binary
 */
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const usage = "Usage: node scripts/print-mcp-config.mjs <target-path>";

let env;
try {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      help: { type: "boolean", short: "h" },
    },
  });
  if (values.help) {
    process.stdout.write(usage + "\n");
    process.exit(0);
  }
  if (positionals.length !== 1 || !positionals[0])
    throw new Error("Expected one target path");
  env = { REA_TARGET_PATH: resolve(positionals[0]) };
} catch (error) {
  process.stderr.write(`${error.message}\n${usage}\n`);
  process.exit(1);
}

const config = {
  mcpServers: {
    r2rea: {
      command: process.execPath,
      args: [fileURLToPath(new URL("./rea.mjs", import.meta.url)), "mcp"],
      env,
    },
  },
};

process.stdout.write(`${JSON.stringify(config, null, 2)}\n`);
