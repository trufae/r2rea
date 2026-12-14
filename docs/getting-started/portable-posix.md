# POSIX portable directory

This portable macOS or Linux distribution includes R2REA, its production Node
dependencies, the authored skill, and Node.js. It does not include npm. Copy the
complete directory to its final location; no package manager or download is
required to start the included CLI or MCP server.

```sh
./r2rea --help
./r2rea setup --client codex --dry-run --json
```

Review the setup plan before applying it with `setup --client codex --yes`.
After setup, run `./r2rea doctor --client codex --skill --json` to check the
bundled runtime, client registration, and installed skill offline.

External tools such as radare2, apktool, Java, browsers, and optional analysis
toolchains are not included. The portable directory does not make online
analysis, provider downloads, or `r2rea update` work without a network. Replace
it with a separately prepared directory to update offline.

The `runtime/LICENSE` file contains Node.js's license notices. R2REA and
dependency notices remain with their files under `app`. `portable.json` records
the runtime, dependency versions, and SHA-256 of every other output file. It is
an inventory, not a signature or a claim that every optional provider has been
verified.

## Prepare a directory on a build machine

Use the pinned Node.js version in `.nvmrc`, a clean locked dependency
installation, and an extracted official Node.js distribution for this platform
and architecture.

```sh
npm ci
npm run build:cached
npm run package:portable:posix -- \
  --node-directory /tmp/node-v24.22.1-darwin-arm64 \
  --output-directory /tmp/r2rea-portable
```

The output directory must not already exist. A failed build leaves its partial
directory for inspection and does not write `portable.json`. Archive the entire
completed directory, including `app/node_modules`, and extract it at another
path before publishing it.
