# R2REA

[![CI](https://github.com/trufae/rea/actions/workflows/ci.yml/badge.svg)](https://github.com/trufae/rea/actions/workflows/ci.yml)

R2REA is a fork of [REA](https://github.com/morluto/rea) for local analysis
with radare2. You can use it from the `r2rea` command line or through MCP.

## Why fork REA?

We wanted to build REA around radare2. After the upstream maintainers
[declined to merge our radare2 prototype as submitted](https://github.com/morluto/rea/pull/4148#issuecomment-6778683748),
we started R2REA so we could develop and try out those ideas independently.

R2REA last synced with the official REA `main` branch at
[`1341ec96f541`](https://github.com/morluto/rea/commit/1341ec96f541e9238be3472f84bc5aa4113df762),
dated December 14, 2026.

The main differences are visible in day-to-day use.

- **One native engine.** R2REA uses radare2 for native analysis and its
  companion tools rabin2 for file information and radiff2 for comparisons.
  Local format readers and evidence workflows remain available. ADB and
  Apktool are optional for Android device access and resource decoding.
- **Less maintenance.** No mandatory Git hooks or exact Node.js version.
  Upstream automation is opt-in, and `npm test` runs a smaller radare2 suite.
  The package, executable, MCP registration, skill and configuration
  directory use the name `r2rea`. Existing `REA_*` environment names remain
  available for configuration.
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
outside PATH. To save that choice, run
`node scripts/rea.mjs config --set REA_R2_COMMAND=/absolute/path/to/radare2`.
The corresponding setting for comparisons is `REA_RADIFF2_COMMAND`.
Environment values take precedence over saved paths. Run `node scripts/rea.mjs --help` for CLI help or
`node scripts/rea.mjs mcp` to start the local server. A local `npm link`
makes the `r2rea` command available on PATH.

To open a file automatically when MCP starts, set `REA_TARGET_PATH` for that
server. Run `node scripts/print-mcp-config.mjs ./sample.dll` to print an
example with an absolute path. Setup leaves this per-session choice out
of client registrations.

The upstream distribution still uses `npx rea-agents setup` and
`npx rea-agents@latest setup`. Those commands install upstream REA.
Use the checkout commands above for this fork.

## Native analysis

Use radare2 5.9 or later. Try a single ELF, PE or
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

Use `inspect-native-load-image` to see which addresses map to the file.
For an entry point known by file offset, use
`r2rea decompile ./program --file-offset 0x78` with the actual offset.
The offset must map to exactly one function entry. For a single address,
`inspect-native-instruction` and `resolve-native-call-targets` report what
the decoder can establish statically.

See [R2FOLLOWUPS.md](R2FOLLOWUPS.md) for engine fixes and the scope of
local verification.

### Save and resume radare2 projects

For an MCP session, call `start_radare2_session` with the binary path. Run
your analysis with `radare2_command`, then call `save_radare2_project` with
the session ID and a new filename such as `analysis.rprj`. You can close the
session and resume later by starting a new one on the same binary with
`project_path` set to the saved file. Once the project has loaded, any
`initial_commands` run against the restored state.

From the CLI, use the native project commands through
`execute-radare2-command`. Pick a new project filename for `prj save`.

```sh
r2rea execute-radare2-command ./program 'aaa; prj save ./analysis.rprj'
r2rea execute-radare2-command ./program 'e prj.sandbox=true; prj load ./analysis.rprj; aflj'
```

These workflows require a radare2 build with the `prj` command. The project
records radare2 analysis state such as functions, flags, types, cross-references
and comments. Keep the original binary and use the same loading options when
resuming. R2REA loads the project onto the selected binary with radare2 project
sandboxing. Use Evidence bundles separately to retain observations and
provenance across investigations.

## File inspection and DWARF

Use `r2rea inspect-with-radare2 FILE OPERATION` or the MCP tool
`inspect_with_radare2`. Start with `file_headers` to check the loader. Use
`section_headers`, `symbols`, `imports`, `exports`, `libraries`, `relocations`,
`strings` or `entry_points` to narrow the question. For WebAssembly, try
`exports` and `disassemble`. Use `r2rea list-radare2-architectures` to see
which decoders are available.

For ELF layout use `header_fields`, `segments`, `section_headers` and
`maps`. These also work on saved ELF cores. Use
`r2rea inspect-elf-notes ./core` to read recorded signal and mapping
metadata.

The [saved core guide](docs/guides/native/recorded-crashes.md) maps each
question to a file view. No Python bridge, GDB or LLDB installation is
required. R2REA replaces the old pwntools and pwndbg reports with separate
file views. See the [coverage notes](R2FOLLOWUPS.md#saved-elf-images-and-cores)
for differences in the results.

### Property lists, manifests and signing details

```sh
r2rea inspect-with-radare2 ./Info.plist plist
r2rea inspect-with-radare2 ./app.apk apk_manifest
r2rea inspect-with-radare2 ./AndroidManifest.xml android_manifest
r2rea inspect-with-radare2 ./MyApp code_signature
r2rea inspect-with-radare2 ./program.exe code_signature
r2rea inspect-with-radare2 ./MyApp macho_uuid
```

Use `plist` for binary or UTF-8 XML property lists. Use `apk_manifest` to
read the compiled manifest inside the APK, or `android_manifest` for an
extracted binary XML file. These views use radare2 directly.

`code_signature` reads Mach-O signing metadata and entitlements or Windows
PE Authenticode records. Check `file_headers` for the loader's signed flag.
These commands show what the file contains. They do not establish trust.
For a universal binary, select the same slice before comparing hashes or
matching its `macho_uuid` to the DWARF file inside a dSYM. See the
[version and coverage notes](R2FOLLOWUPS.md#property-lists-manifests-and-signing-details).

Use `strings` for strings in recognized sections and `raw_strings` to scan
the whole file. Use `symbols` for names and addresses, `libraries` for linked
libraries and `imports` or `exports` for the public interface.

### DWARF and source lines

For a file with debug information, try

```sh
r2rea inspect-with-radare2 ./program dwarf
r2rea inspect-with-radare2 ./program structures
r2rea inspect-with-radare2 ./program dwarf_lines
```

- `dwarf` shows records that radare2 imported from DWARF, including
  function signatures, arguments, local variables, globals and locations.
- `dwarf_units` lists compilation unit paths. Use `source_line --address 0x8000040`
  with an address from your file for a specific line.
- `dwarf_files` lists source paths. `dwarf_lines` maps addresses to lines
  and can include text from local source files.
- `signatures`, `structures`, `types`, `typedefs`, `enums` and `unions`
  query radare2's combined type database. Check the original debug records
  before attributing a type or calling convention to the compiler.

An empty view can mean that the debug file is missing or that the loader
could only read part of it. See [DWARF findings](R2FOLLOWUPS.md#dwarf)
for examples, fixes and limitations.

## Resources and architecture slices

Run `r2rea inspect-with-radare2 ./app.exe resources` to see the loaded
plugin’s resource table. Pick its `index`, which can differ from the
numeric resource ID. These commands read one page, export the resources
to a fresh directory, or list the architecture slices of a universal file.

```sh
r2rea inspect-with-radare2 ./app.exe resource_read --resource-index 0
rabin2 -xu -o ./exported-resources ./app.exe
r2rea inspect-with-radare2 ./universal slices
rabin2 -Aj ./universal
```

Pass `next_offset` as `--member-offset` to read another page. The same
workflow works for supported Apple resources and GNOME GResources.
For a universal Mach-O, `r2rea inspect-artifact ./universal` lists the
slices. Choose an occurrence ID and run
`r2rea extract-artifact ./universal --occurrence-id ID --output-root ./selected`
to copy just that slice. Keep `rabin2` on PATH. See the
[Mach-O notes](R2FOLLOWUPS.md#universal-mach-o-slices) for version details.

See [resource checks](R2FOLLOWUPS.md#binary-resources) for the formats tested.

## Ethereum contracts

Use a file containing the deployed EVM bytecode in binary form. If you have
a hex string, decode it first. Creation code includes a separate initializer.

```sh
r2rea inspect-with-radare2 ./runtime.bin evm_interface
```

This runs radare2's `aeEj` without executing the contract. Check `aeE?` in
radare2 for availability. Each selector has an entry offset, inferred
argument types and a mutability estimate. Check `partial` before using a
result. A `word` is an unconstrained 32-byte value and `dynamic` is an
indirect argument whose exact type remains open. See the
[EVM notes](R2FOLLOWUPS.md#evm-interface-inference) for examples and limits.

## Java classes and JARs

Run `r2rea inspect-artifact ./example.jar` and find the class you want.
Use the class entry’s `occurrence_id` in the first command. Read the
extracted path from the result. For a loose class, start with the second
command. The last command needs an r2dq build with JVM stack support.

```sh
r2rea extract-artifact ./example.jar --occurrence-id "CLASS_ID"
r2rea inspect-with-radare2 ./Demo.class java_class
r2rea inspect-with-radare2 ./Demo.class java_method --address 0x13b
```

Replace `0x13b` with the selected method’s `addr` in hex. Use the
descriptor to distinguish overloads. For a read-only JAR preview, use
`filesystem_list --filesystem zip` or `filesystem_read --filesystem zip --member /Demo.class`
with `inspect-with-radare2`. See [Java coverage](R2FOLLOWUPS.md#java-classes-and-jars).

## Android and managed files

Use `classes` on a DEX file, a Java class or a .NET assembly to list the
classes and methods recognized by the loaded plugin. For Android, select
the relevant `classes*.dex` member from the APK. With r2garlic installed,
use a method's `addr` from `classes`, converted to hex, in place of
`0x1c0` below.

```sh
r2rea inspect-with-radare2 ./classes.dex classes
r2rea inspect-with-radare2 ./classes.dex dex_method --address 0x1c0
r2rea inspect-with-radare2 ./classes.dex dex_class --address 0x1c0
```

Use `dex_info` for DEX metadata or `dex_classes` for the whole file.
Recovered Java is an approximation.

For a WebAssembly module, use `r2rea inspect-with-radare2 ./module.wasm exports`
to list exported symbols. This reads the module without running it.

For a .NET assembly, run `classes` first. Choose a method and convert its
`addr` to hexadecimal. These examples use `0x402051` for the same method
in both views.

```sh
r2rea inspect-with-radare2 ./Arithmetic.dll classes
r2rea inspect-with-radare2 ./Arithmetic.dll disassemble --symbol 0x402051
r2rea inspect-with-radare2 ./Arithmetic.dll csharp_method --address 0x402051
```

Radare2 disassembles CIL (also called MSIL). The optional r2dq plugin
(`pdq` in r2pm) reconstructs C# for one method. Check its output against
the CIL and the recorded signature. Use `r2rea doctor --provider radare2`
to check for the plugin. Whole-project export is outside this workflow.

ADB and APKTool remain optional. Check their local installations with
`r2rea inspect-adb-client` and `r2rea inspect-apktool-client`. Use
`REA_ADB_PATH` or `REA_APKTOOL_COMMAND` to select an executable outside PATH.
`r2rea decode-android-resources ./app.apk` uses APKTool for the manifest
and resources. APK rebuilding still runs separately through APKTool.

## R2REA and r2mcp

R2REA starts the configured radare2 executable directly. It uses r2pipe2
for persistent sessions. Its own MCP server exposes R2REA workflows and
does not depend on r2mcp's tool names, argument schemas or launch flags.
An r2mcp sandbox applies only to that server. If you require that sandbox,
use the configured r2mcp server for the task.

Use the connected server's `tools/list` response to see what is available.
R2REA can also limit its advertised tool families through
`REA_MCP_TOOL_FAMILIES`. For example, `session,direct` selects the session
and direct tool families. This setting controls the available interfaces
and does not isolate a process.

## Files and radare2 plugins

Run `r2rea doctor --provider radare2` to see which optional plugins are loaded.
Search the installed guidance with `r2rea guidance --query "Hermes bytecode"`
or use `search_guidance` and `read_guidance_section` over MCP.
For an APK or IPA, first select the file inside the app you want to inspect.
Use `r2rea execute-radare2-command FILE 'COMMAND'` or ask your agent to run
`execute_radare2_command` with the same path and command.

| Target                                                   | Plugin                                              | First command                                                                                                                    |
| -------------------------------------------------------- | --------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| Flutter / Dart AOT in `libapp.so` or `App.framework/App` | [r2flutter](https://github.com/radareorg/r2flutter) | `r2flutter -jH` reads the snapshot header and version information.                                                               |
| React Native bundle or `.hbc` file                       | [r2hermes](https://github.com/radareorg/r2hermes)   | `iIj` identifies the format. If it reports Hermes bytecode, `pd:hf` lists functions. A bundle can also contain plain JavaScript. |
| Unity IL2CPP `global-metadata.dat`                       | [r2unity](https://github.com/radareorg/r2unity)     | `r2unity-ij` reports the metadata version and counts. Use `r2unity-cj` for classes or `r2unity-Sj` for assemblies.               |
| Files with a known binary layout                         | [r2hexpat](https://github.com/radareorg/r2hexpat)   | `hexpatj /path/to/format.hexpat` reads the fields described by a trusted .hexpat pattern.                                        |
| Local YARA rules                                         | r2yara                                              | Use `yara_rules` to check the loaded rules and `yara_matches` to see which ones matched.                                         |
| Android `classes.dex`                                    | r2garlic                                            | `pd:Gi` shows DEX information.                                                                                                   |
| Native code                                              | r2decomp or r2zword                                 | `pd:vd` supports x86-64 and ARM64. `pdw` gives a second pseudocode view with r2zword.                                            |

For example, to check a Flutter snapshot from the checkout, run
`node scripts/rea.mjs execute-radare2-command ./libapp.so 'r2flutter -jH' --json`.
Plugins run locally. Only use patterns you trust and that match the file.
Keep track of patterns and companion files separately because the input digest
covers only the selected file.

[Radius2](docs/guides/native/radius2.md) is a separate symbolic execution tool.
`r2rea doctor --provider radare2` checks the version of a local installation.
Use `r2rea guidance --query Radius2` for help interpreting model results
alongside R2REA's static Evidence.

For a raw image, `--base-address 0x2000` maps file offset zero at that
address and skips format detection. Select the decoder with `--asm-arch`,
`--asm-bits` and `--asm-cpu`. For example, check the map with
`r2rea execute-radare2-command ./image.bin omj --base-address 0x2000 --asm-arch arm --asm-bits 32`.

### Find embedded files and firmware regions

Run this command to look for archives, compressed streams and filesystems
inside a local file. You can also ask your agent to run it.

```sh
r2rea inspect-with-radare2 ./image.bin file_regions --json
```

In MCP, use `inspect_with_radare2` with `operation: "file_regions"`.
R2REA runs radare2's `/mj` on the raw file. It does not need Binwalk.
The JSON in `normalized_result.stdout` lists byte offsets and descriptions.
An archive can produce several hits. Check the header before using a
reported size. Subtracting consecutive offsets can give a wrong length.
This view does not extract files or assign Binwalk confidence scores.

Check `completion_status`, `stderr` and `output_truncated`. Older radare2
builds can miss tar and ISO images. See the [file comparisons](R2FOLLOWUPS.md)
for tested versions, fixes and remaining differences.

#### Look inside a filesystem or compressed stream

Use the byte offset from `file_regions` as `--file-offset`. Omit it when
the image starts at byte zero. For example, if a tar starts at byte 2318,
list its contents and then read a file by its path inside the archive.

```sh
r2rea inspect-with-radare2 ./image.bin filesystem_list --filesystem tar --file-offset 2318 --json
r2rea inspect-with-radare2 ./image.bin filesystem_read --filesystem tar --file-offset 2318 --member /notes.txt --json
r2rea inspect-with-radare2 ./rootfs.img filesystem_list --filesystem ubifs --directory /etc --json
r2rea inspect-with-radare2 ./disc.iso filesystem_list --filesystem iso9660 --json
r2rea inspect-with-radare2 ./data.lz4 compressed_stream --json
```

The mount exists only inside radare2. `filesystem_read` returns a block
of bytes in `hex`. If the result includes `next_offset`, repeat the same
command with that value as `--member-offset`. Keep `--file-offset` unchanged.
No files are extracted to disk.

`compressed_stream` decodes one LZ4 frame or standalone `.lzma` stream.
`consumed` gives its length in the input, `size` gives the decoded length,
and `preview_hex` shows the first block. The build needs `liblz4` or
`liblzma` for the selected format. Check `mc?` for `mcj` and `prg?` for
`prgj` in radare2 if these commands return errors or help text.

In MCP, use the same operations with `inspect_with_radare2`. For example,
`{"operation":"filesystem_list","path":"/tmp/rootfs.img","filesystem":"ubifs","directory":"/etc"}`.
Use `file_offset` and `member_offset` for the two byte offsets.

#### Disk image forensics

Use a local image or a copy of the disk. R2REA opens it read-only and
returns bytes in the result. It never mounts the image on your computer
or writes a recovered file. Use the same `--file-offset` on each call
when the filesystem sits inside a larger image.

```sh
r2rea inspect-with-radare2 ./disk.img filesystem_deleted --filesystem ext4 --depth 2 --json
r2rea inspect-with-radare2 ./disk.img filesystem_ranges --filesystem ext4 --range-state slack --json
r2rea inspect-with-radare2 ./disk.img filesystem_carve --filesystem ext4 --area slack --pattern-hex 504b0304 --json
```

Slack is the space left in allocated blocks after a live file ends.
The last command looks there for a ZIP header. Omit `--pattern-hex` to
search for file signatures. Other search areas include `free`, `orphan`
(allocated with no known live owner), `unwritten` and `deleted`.
A hit is a lead. Check who claims its byte offset with `filesystem_owners`.

If the deleted listing shows ID 12, inspect its surviving blocks before
reading the recoverable bytes.

```sh
r2rea inspect-with-radare2 ./disk.img filesystem_extents --filesystem ext4 --entry 12 --json
r2rea inspect-with-radare2 ./disk.img filesystem_recover --filesystem ext4 --entry 12 --json
```

Check `available` against the original `size` in the JSON inside
`normalized_result.stdout`. Recovery stops if a block was reused.
A scan of the deleted area can still find later fragments. If there is a
`next_offset`, use it as `--member-offset` to read the next page.

In MCP, call `inspect_with_radare2` with the same operation. Pass IDs as
strings, for example
`{"operation":"filesystem_recover","path":"/tmp/disk.img","filesystem":"ext4","entry":"12"}`.
Features vary by filesystem and radare2 build. See the
[forensics reference](R2FOLLOWUPS.md#disk-image-forensics) for allocation
maps, file history, journal records, required commands and tested images.

### Check a file with YARA

Run `r2rea doctor --provider radare2` to check for r2yara. If you want
to install it, run `r2pm -ci r2yara`. You can ask your agent to do this.

```sh
r2rea inspect-with-radare2 ./sample.bin yara_rules
r2rea inspect-with-radare2 ./sample.bin yara_matches
```

The second command lists the rules loaded by r2yara and prints matching
names under `Matching rules`. It reads the file as raw bytes. An empty
rule list means nothing was checked. On large files the plugin can scan
in chunks, so matches across chunk boundaries can be missed. The file
digest covers the sample only. Keep a separate copy of the rules you used.

### Other r2pm packages

Use `r2pm -s` to browse the local package catalog and `r2pm -l` to list
installed packages. The two lists can differ from what the running radare2
loads. For example, doctor checks for the r2frida I/O plugin without opening a
process. R2REA’s file commands take local files and do not attach to apps.

| File or question            | What to check                                                                            |
| --------------------------- | ---------------------------------------------------------------------------------------- |
| GGUF model metadata         | Look for the `gguf` loader. Try `iIj` for identification and `iSj` for sections.         |
| QuickJS or Lua 5.3 bytecode | Check for `qjs` or `r2-lua53`. Use `iIj` to see which loader recognized the file.        |
| SquashFS                    | Check for the built-in `squashfs` or the separate `fs-squash` plugin.                    |
| EWF disk images             | Doctor checks for the `io-ewf` I/O plugin. The file commands accept local paths only.    |
| Other pseudocode views      | `pdq` uses ESIL. `r2revng` provides `pd:r` and also needs a working rev.ng installation. |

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

See [supported targets](docs/reference/supported-targets.md) for the tools
available in R2REA. The [development guide](CONTRIBUTING.md) covers builds and checks.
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
