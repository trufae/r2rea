# R2REA

R2REA is a fork of [REA](https://github.com/morluto/rea) for local analysis
with radare2. You can use it from the `r2rea` command line or through MCP.

## Why fork REA?

We wanted to build REA around radare2. After the upstream maintainers
[declined to merge our radare2 prototype as submitted](https://github.com/morluto/rea/pull/4148#issuecomment-6778683748),
we started R2REA so we could develop and try out those ideas independently.

Here’s what we’re changing.

- **One analysis engine.** R2REA uses radare2 by default for native analysis.
  We removed the IDA and Kuna adapters and moved one-shot Rizin commands to
  radare2. We’re retiring other integrations as their workflows move to
  radare2 and its plugins.
- **Less maintenance.** No mandatory Git hooks or exact Node.js version.
  Upstream automation is opt-in, and `npm test` runs a smaller radare2 suite.
- **Room to experiment.** Try the same file and question in R2REA and REA.
  Compare the results, the evidence behind them and the time each took.
  If something radare2 does here could help the original project, feel free
  to [contribute it to REA](https://github.com/morluto/rea/blob/main/CONTRIBUTING.md).

## Run from source

Use Node.js 22.15 or later. The version in `.nvmrc` is a build reference.
Install radare2 separately. Run these commands from this directory.

```sh
npm ci
npm run build:cached
node scripts/rea.mjs doctor --provider radare2
```

Set `REA_R2_COMMAND` to the absolute path of your radare2 executable if it is
outside PATH. Run `node scripts/rea.mjs --help` for CLI help or
`node scripts/rea.mjs mcp` to start the local server. A local `npm link`
makes the `r2rea` command available on PATH.

The upstream distribution still uses `npx rea-agents setup` and
`npx rea-agents@latest setup`. Those commands install upstream REA.
Use the checkout commands above for this fork.

## Native analysis

The default native engine is radare2 5.9 or later. Try a single ELF, PE or
thin Mach-O file. Use the exact name or address from the first command in
place of `main` if needed.

```sh
r2rea list-procedures ./program
r2rea instructions ./program main
r2rea decompile ./program main
r2rea function ./program main
r2rea procedure-references ./program main --direction outgoing
```

In MCP, open the file with `open_binary`. Procedure and string searches,
address lookups, direct callers, callees, references, instructions and
pseudocode share a radare2 session. Static analysis can miss indirect calls.
The pseudocode is an interpretation of the compiled code.

## Files and radare2 plugins

Run `r2rea doctor --provider radare2` to see which optional plugins are loaded.
For an APK or IPA, first select the file inside the app you want to inspect.
Use `r2rea execute-radare2-command FILE 'COMMAND'` or ask your agent to run
`execute_radare2_command` with the same path and command.

| Target | Plugin | First command |
| --- | --- | --- |
| Flutter / Dart AOT in `libapp.so` or `App.framework/App` | [r2flutter](https://github.com/radareorg/r2flutter) | `r2flutter -jH` reads the snapshot header and version information. |
| React Native bundle or `.hbc` file | [r2hermes](https://github.com/radareorg/r2hermes) | `iIj` identifies the format. If it reports Hermes bytecode, `pd:hf` lists functions. A bundle can also contain plain JavaScript. |
| Unity IL2CPP `global-metadata.dat` | [r2unity](https://github.com/radareorg/r2unity) | `r2unity-ij` reports the metadata version and counts. Use `r2unity-cj` for classes or `r2unity-Sj` for assemblies. |
| Files with a known binary layout | [r2hexpat](https://github.com/radareorg/r2hexpat) | `hexpatj /path/to/format.hexpat` reads the fields described by a trusted ImHex pattern. |
| Android `classes.dex` | r2garlic | `pd:Gi` shows DEX information. |
| Native code | r2decomp or r2zword | `pd:vd` supports x86-64 and ARM64. `pdw` gives a second pseudocode view with r2zword. |

For example, to check a Flutter snapshot from the checkout, run
`node scripts/rea.mjs execute-radare2-command ./libapp.so 'r2flutter -jH' --json`.
Plugins run locally. Only use patterns you trust and that match the file.
Keep track of patterns and companion files separately because the input digest
covers only the selected file.

For a raw image, `--base-address 0x2000` maps file offset zero at that
address and skips format detection. Select the decoder with `--asm-arch`,
`--asm-bits` and `--asm-cpu`. For example, check the map with
`r2rea execute-radare2-command ./image.bin omj --base-address 0x2000 --asm-arch arm --asm-bits 32`.

### Other r2pm packages

Use `r2pm -s` to browse the local package catalog and `r2pm -l` to list
installed packages. The two lists can differ from what the running radare2
loads. For example, doctor checks for the r2frida I/O plugin without opening a
process. R2REA’s file commands take local files and do not attach to apps.

| File or question | What to check |
| --- | --- |
| GGUF model metadata | Look for the `gguf` loader. Try `iIj` for identification and `iSj` for sections. |
| QuickJS or Lua 5.3 bytecode | Check for `qjs` or `r2-lua53`. Use `iIj` to see which loader recognized the file. |
| SquashFS | Check for the built-in `squashfs` or the separate `fs-squash` plugin. |
| EWF disk images | Doctor checks for the `io-ewf` I/O plugin. The file commands accept local paths only. |
| Other pseudocode views | `pdq` uses ESIL. `r2revng` provides `pd:r` and also needs a working rev.ng installation. |

Use `r2pm -d PACKAGE` to read package notes. For example, `r2svd` reads
peripheral descriptions and `r2crash` parses crash logs. Doctor checks plugin
registrations without installing packages or testing external dependencies.
Its JSON includes the decompiler commands reported by `LDj` when available.
Some versions omit registered plugins from that list. See
[radare2 follow-ups](R2FOLLOWUPS.md) for the fix and verification commands.

## Testing

Run `npm test` for the radare2 checks, including the CLI, MCP sessions and
cleanup. The installed-engine tests run when a compatible radare2 is on PATH.
Set `REA_R2_REQUIRED=1` to require them. Use `npm run test:focused -- PATH`
for a specific test file or `npm run test:all` for the full suite.

## Documentation

The [development guide](CONTRIBUTING.md) covers builds and checks.
The [inherited guides](docs/README.md) describe the original distribution.
Package names, installation instructions and supported tools can differ here.

## Disclaimer

See [DISCLAIMER.md](DISCLAIMER.md) for responsible-use guidance.

The project's position on illegal or unauthorized use covers all REA versions,
distribution channels, and platforms; each copy retains its applicable licenses.

REA is for lawful research, education, interoperability, software preservation,
and analysis of software you own or are authorized to examine.

## License

[MIT](LICENSE)

REA-authored code is licensed under MIT. Third-party material retains its own
licenses and copyright notices; see
[Third-party notices](THIRD_PARTY_NOTICES.md) for the dependency inventory,
preserved license texts, and external-tool terms.

**You must legally obtain and be authorized to use commercial tools**, including
IDA Pro / Hex-Rays decompilers, Hopper, and JEB, under their applicable
licenses. REA grants no tool license, key, or activation entitlement. Trials and
demos remain subject to vendor terms, including user, feature, automation, and
output sharing restrictions. Cracked copies, stolen keys, unauthorized key
sharing, and bypassing license restrictions are not authorized. This guidance
does not amend MIT or third-party licenses.
