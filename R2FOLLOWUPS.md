# radare2 follow-ups from R2REA

## Embedded file regions

The former `inspect_firmware_regions` adapter asked Binwalk for an
inspection-only report. Extraction used a separate Unblob workflow.
R2REA now offers `file_regions` through the existing radare2 inspection
tool. It maps raw file offset zero at zero and runs `/mj`. The observation
retains the input digest, command arguments, provider banner, output,
diagnostics and completion status. No external Binwalk process runs.

### Comparison on macOS arm64

I ran Binwalk 3.1.0 with the old adapter's options
(`--quiet --search-all --threads 1 --log REPORT FILE`) and compared the
offsets with radare2 6.2.7. The public fixtures below are from
`radare2-testbins` revision `b1100ff`. The comparison used the default
radare2 magic database before and after the fixes below.

| Sample                                      | Binwalk                                                   | Updated radare2                                                                                                                        |
| ------------------------------------------- | --------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `dex/org.radare.radare2installer.apk`       | One ZIP at 0, 127357 bytes                                | 21 local ZIP headers starting at 0 and an end record. These describe one archive.                                                      |
| `fs/iso-joliet-rockridge.iso`               | ISO at 0, report size 262144 but description says 0 bytes | One primary ISO descriptor at image offset 0. The sample has zeroes in both geometry fields.                                           |
| `fs/ubifs.img`                              | UBIFS at 0, 5764352 bytes                                 | One UBIFS superblock at 0. Its 22 logical eraseblocks of 262016 bytes account for 5764352 bytes. The scan also found embedded content. |
| `fs/ext2.img`, `fs/ext3.img`, `fs/ext4.img` | EXT at 0                                                  | All three identified at 0 with distinct filesystem versions. Only the starting header was checked with radare2.                        |
| `other/hello-world.lzma`                    | Dictionary size 8388608                                   | Same. The old value was 32768.                                                                                                         |
| `fs/hfsplus-forensic/hfsx.img.gz`           | gzip at 0                                                 | gzip at 0. A separate prefixed sample also matched at the unaligned offset 5.                                                          |

An additional mixed file placed gzip, ZIP, XZ, Zstandard, bzip2 and a
POSIX tar at offsets 15, 1045, 1174, 1594, 1940 and 2318. Both engines
found gzip, XZ, bzip2 and tar at the same offsets. Only radare2 reported
the small stored ZIP and Zstandard frame in this sample. Both identified
a separate 157-byte device tree built with `dtc` and an LZ4 frame made
with `lz4`. R2REA CLI and MCP returned identical scan text and matching
file digests for the mixed file, APK, ISO, UBIFS, LZMA, DTB and LZ4 cases.

### Changes on radare2 master

- `03ebb70ba6` reads overlapping windows in magic searches. The old
  256-byte display block missed the tar marker at 257 and ISO descriptor
  at 32768. Search results no longer depend on the display block size.
- `c4dbadc364` checks the ISO primary descriptor and the UBIFS superblock
  node type. Supplementary and terminating ISO descriptors had produced
  duplicate starts at 2048 and 4096 after the window fix.
- `23d5e734ed` recognizes flattened device trees, LZ4 and Zstandard frames,
  and reads the LZMA dictionary from the little-endian field at byte 1.
- `1eeaf624fc` checks ext geometry and revision, the GRUB version and
  unsigned DOS relocation offsets. On the UBIFS sample the counts of
  apparent ext, GRUB and DOS headers fell from 43, 25 and 20 to 0, 0 and 1.
  The remaining DOS hit is unverified.

### Checking a candidate with radare2

R2REA commit `936f91708` adds three operations to `inspect_with_radare2`.
Pass the raw offset from `file_regions` as `file_offset`. The Evidence
identifies the whole input, even when the observation concerns one member
or stream. The selected path is inside the mounted image. Each request
uses a fresh radare2 process with file offset zero mapped at zero.

| Operation           | Native commands | Result in `normalized_result.stdout`                                     |
| ------------------- | --------------- | ------------------------------------------------------------------------ |
| `filesystem_list`   | `m` and `mdj`   | Entries in one directory, starting at the root by default                |
| `filesystem_read`   | `m` and `mcj`   | Member size, offset, bytes in hex and any continuation offset            |
| `compressed_stream` | `prgj`          | Codec, input offset, bytes consumed, decoded size and first block in hex |

- `9d4b841bfd` passes tar and ISO member sizes from directory records
  through the GRUB filesystem reader. Previously the 500-byte `notes.txt`
  and 16-byte ISO file `A` both showed zero. It also fixes tar directory
  boundaries (`doc` versus `docs`), leading `./` and USTAR prefixes, and
  identifies symlinks in UBIFS listings.
- `725d35e84d` adds `mcj`. Both `mdj` and `mcj` accept a base64-encoded
  virtual path so spaces and command punctuation remain data. A read at
  EOF returns an empty page. A read past EOF reports an error.
- `46e2f55264` adds `prgj`. Make and Meson detect optional `liblz4` and
  `liblzma` independently. The older `prgl` command expects a raw block.
  A framed stream needs its block headers, end marker and any checksums
  handled by the frame decoder. The LZMA decoder uses the radare2 `bm`
  memory limit. A missing codec or failed decode gives no verified size.

### Verification and remaining limits

On macOS arm64, CLI and MCP agreed on 23 live calls, including both
successful reads and rejected operations. A five-byte prefix put all
three filesystems at offset 5. Two UBIFS pages at member offsets 0 and
256 reconstructed the 396-byte OpenWrt `/etc/banner`. I also checked
the tar member at offset 2318 in the mixed input and compared the
ISO9660 `README.MD` with an independent read of `fs/iso.img`.

The same 947013-byte input produced a 50869-byte LZ4 frame and a
47868-byte LZMA-Alone stream. Both decoders stopped before trailing
data and returned the expected prefix. Empty streams worked and
truncated streams were rejected. The public `other/smol.lzma` sample
also failed to reach an end marker in both radare2 and `xz`.

The mount operation expects the raw filesystem, including a UBIFS
superblock for UBIFS. It does not reconstruct a UBI container. Use the
start of the tar for a full listing. A later member header may yield only
a suffix. The tar reader uses 32-bit archive offsets. The stream operation
does not recursively mount decoded archives, concatenate frames or handle
raw LZ4 blocks and XZ containers. Check `mLj`, `mc?` and `prg?` on other
builds. Treat help text or an error as a failed inspection.

### Coverage limits

The output is a list of signature candidates. The `depth` field tracks
magic rule recursion. It does not describe archive nesting. Some hits are
incidental, including a batch-file signature inside the LZ4 sample.
The magic database can change independently of the executable. Check the
database and stderr when reproducing a result. A failed database load
with an empty array is reported as rejected.

Binwalk can group archive members, supply confidence scores and report or
infer stream lengths. The scan leaves lengths unknown unless a format field
or independent check supports them. It does not infer a partition from
the next hit. R2REA removed the Binwalk adapter and submodule. The original
comparison above records the differences at the time of migration. Neither recursive extraction nor full
Binwalk format coverage was tested.

## Disk image forensics

R2REA `7181eab21` adds these operations to `inspect_with_radare2`.
Use [the CLI examples](README.md#disk-image-forensics) to get started.
Each call opens the input read-only, mounts the selected filesystem at
`/image` inside radare2 and closes it on exit. Give paths relative to the
mount root, such as `/live`. Keep the same input digest, filesystem and
`file_offset` when following up on a result. The ext2 plugin also handles
`ext3` and `ext4`.

| Operation                 | Native command                                         | What to look for                                                                                                                                                         |
| ------------------------- | ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `filesystem_deleted`      | `mdxj`, `mdxrj`                                        | Deleted names and IDs in one directory, a recursive walk with `depth` from 1 to 64, or a `directory_id` lookup. On ext, ID `"0"` finds free inodes with synthetic names. |
| `filesystem_info`         | `mij`                                                  | Identity, size, flags and any known disk offset for an `entry` path or ID.                                                                                               |
| `filesystem_extents`      | `miej`                                                 | Logical file offsets and backing ranges. Use a path for a live file or a deleted ID to check recoverable mappings.                                                       |
| `filesystem_recover`      | `mgxj`                                                 | Up to 4096 bytes of checked recovery per call, starting at `member_offset`.                                                                                              |
| `filesystem_ranges`       | `mfuj`                                                 | Volume-relative logical offsets and physical image offsets for one `range_state`.                                                                                        |
| `filesystem_map`          | `pzgj`                                                 | Up to `cells` buckets, default 64. Check `allocation_status` and `file_status` independently.                                                                            |
| `filesystem_owners`       | `mfoj`                                                 | Live paths and retained deleted claims at one physical `disk_offset`.                                                                                                    |
| `filesystem_carve`        | `/mj`, `/xj`                                           | Magic candidates at `offset` or exact `pattern_hex` hits at `addr` inside one `area`.                                                                                    |
| `filesystem_versions`     | `mivj`                                                 | Retained versions of a path or ID, with evidence of how each matches.                                                                                                    |
| `filesystem_version_read` | `mcvj`                                                 | A page of hex and the version selected by zero-based `version_index`.                                                                                                    |
| `filesystem_journal`      | `m:ext2 journalj`, `journal-inodesj`, `journal-namesj` | Committed internal ext3/4 journal evidence. Use `journal_view` of `blocks` first. Supply a `sequence` for `names` or to filter `inodes`.                                 |

### Interpreting a search

Map and carve bounds are physical image offsets, including any prefix.
`from_offset` is inclusive and `to_offset` is exclusive. Ranges and searches
accept `free`, `allocated`, `orphan` (radare2 `fs.lost`), `bad`, `unknown`,
`unwritten` and `slack`. For ranges, `all` covers the first five states.
Ask for the last two separately. They overlap allocated storage.

- `45843192d9` added `fs.slack` for live ext files and directories. Check
  the unused tail of the final block and allocations beyond EOF. Range
  flags 258 combine allocated (2) and slack (256).
- `3d5f718a16` exposes the physical bytes of ext4 unwritten extents. A
  logical read can return zeros even when those bytes contain old data.
- `7dc408fc22` lets `fs.deleted` search later recoverable fragments on
  ext and NTFS after a block has been reused. This search walks retained
  directory entries with a depth and work budget. It can miss unnamed
  inodes. Check warnings before interpreting a search with no hits.

A map cell can combine unrelated ranges. Map bits 32 and 64 denote live
and deleted claims. Check the exact byte and the individual file extents
before inferring overlap. An orphan is allocated without a known live
owner. A deleted claim can point at space now owned by another file.

### Checked reads and history

- radare2 `252db6072b` adds `mgxj`. Default `chain` recovery follows
  retained mappings and stops at a conflict. The optional `contiguous`
  mode on FAT or ext assumes adjacent blocks. File flags 1, 2, 4 and 8
  denote deleted, heuristic, partial and conflict. Compare `available`
  with `size` and check `status` and `complete` even when the process
  succeeded. A valid partial prefix can accompany a mapping error.
  Use `next_offset` as `member_offset` until the prefix ends.
- radare2 `9aba5a8103` adds `mfoj` and `mcvj` and accepts encoded paths
  in `mij` and `miej`. Native version references introduced by
  `0dda9bddf3` expire on unmount. Each version read selects and opens
  the row on the same mount. Recheck the returned source, object,
  generation and transaction where available before joining pages.
  Historical directory names may be ambiguous. No journal is replayed.

Pass exact decimal or hexadecimal ID strings from the original output.
An HFS+ ID such as `9223372036854784796` loses precision in a JavaScript
Number. FAT IDs are volume-relative directory record offsets. Keep them
separate from physical disk offsets.

### Verification and limits

The generated 64 KiB ext2 fixture starts at byte 7. A four-byte live file
at 8199 shares a block with a deleted claim. The slack marker at 8203
appeared in a slack scan that excluded the live bytes. A deleted-area
scan skipped that live block and found the surviving tail at 11271.
Checked recovery stopped at 1024 of 2052 bytes with flags 13. The test
uses known bytes and offsets without another REA provider or a host
filesystem utility.

On macOS arm64 with radare2 6.2.7 the CLI and MCP agreed on 34 cases
using this fixture and `radare2-testbins` revision `b1100ff`. Checks covered
input digests, selected parameters, results and rejected requests. The
comparison ignored only the mount-specific `ref` field in version rows.
FAT12 chain recovery returned 512 of 522 bytes. Explicit contiguous mode
returned 522 with the heuristic flag. NTFS recovery stopped at 2560 of
18432 bytes while a deleted-area scan found later fragments. The ext4
journal returned different bytes for transactions 201 and 202. The HFS+
ID above selected a 27-byte catalog entry. A classic HFS version read
returned 23 bytes.

Check `mLj`, `mg?`, `mc?` and `e search.in=?` in the installed build.
The plugin determines which operations it implements. For example, FAT
rejected a slack scan. A missing journal, an unsupported range and an
empty successful search give different results. Always check stderr,
output truncation and the native status in `normalized_result.stdout`.
Btrfs history is wired through the native version interface but was
not exercised with a Btrfs image. These checks cover selected images
and do not establish exhaustive recovery or format support.

## Decompiler discovery

Fixed in the local `radare2` repository on `master`, commit
`465d865b2c92bd465369d59ed6e22b3a85b32c2d`. R2REA commit `8d81e0b81`
includes the engine's decompiler list in the doctor JSON.

On macOS arm64 with radare2 6.2.7, `Lcj` listed five core plugins whose
commands were missing from `LD`, `LDj` and `e cmd.pdc=?`. Each command was
available when queried directly. The shared list in `libr/core/cconfig.c`
only recognized a subset of plugin names.

| r2pm package | Core plugin in `Lcj` | Command added to discovery |
| ------------ | -------------------- | -------------------------- |
| `r2decomp`   | `decomp`             | `pd:vd`                    |
| `r2hermes`   | `core_hbc`           | `pd:h`                     |
| `r2garlic`   | `r2garlic`           | `pd:G`                     |
| `r2revng`    | `revng`              | `pd:r`                     |
| `pdq`        | `pdq`                | `pdq`                      |

The shared lookup now includes a command when its plugin is loaded.
Unloading the plugin removes its entry. Listing a command does not verify
external dependencies or whether the current file is suitable for it.

To compare the engine and R2REA on a machine with these plugins, run

```sh
radare2 -N -q -c Lcj -c LDj -c 'e cmd.pdc=?' -
node scripts/rea.mjs doctor --provider radare2 --json
```

The rebuilt engine reported all five commands in both views. The regression
in `test/db/cmd/cmd_js` registers temporary core plugins and unloads one so
the test can run without installing any packages. From the radare2 checkout,
`COLORTERM=truecolor r2r -u -C test db/cmd/cmd_js db/cmd/cmd_list` passed
all 21 tests. The color setting is for an existing palette test.

## YARA plugin dispatch

On radare2 6.2.7 the `yara` entry appeared in `Lcj`, but the clipboard
command table intercepted both `yr` and `yara`. Commit `98a7aec94b` on
radare2 master delegates those prefixes to plugins, preserving the
installation hint when the plugin is absent. Check `yrv` as well as the
inventory on older builds. R2REA reports both rejection forms even when
the process exits successfully.

Verified with libyara 4.2.1 using an isolated rule directory. The existing
local configuration reported r2yara 1.5.0. A fresh build of r2yara
`f223ca5` reported 1.5.2 and passed the same CLI and MCP checks.
In an MCP session, clearing the defaults and loading a separate trusted
rule changed both the inventory and the matching rule name.
A rule for a text marker at offset zero matched a sample containing it
and produced no match on `Hello.apk`. This plugin version scans mapped
ranges in chunks of up to 16 MiB. Whole-file size, offsets and patterns
that span chunks require independent confirmation.

## DEX plugin compatibility

After radare2 moved to ABI 209, the loader skipped a local ABI 208 build
of r2garlic. On `Hello.dex`, `pd:G @ 0x1c0` printed `ERROR: Unknown subcommand`
and exited with code zero. R2REA records this diagnostic as a rejected
command and preserves the loader warnings and exit code. The warning
alone does not establish that the requested command failed.

Rebuilding r2garlic against the active headers and loading the new plugin
from a temporary directory restored the Java view of `Hello.main`. If
the loader reports an ABI mismatch for r2garlic, run `r2pm -ci r2garlic`
with the same radare2 installation that R2REA uses.

## CIL and C# reconstruction

A local library built with `mcs -target:library -optimize+` contained
`Arithmetic.Add(int x, int y)` and `Arithmetic.Twice(int x)`. With this build,
`icj` reported CIL method addresses 4202577 and 4202582. At `0x402051`,
`pdfj` showed `ldarg.0`, `ldarg.1`, `add`, `ret`. The r2dq plugin with
`pdqe.lang=csharp` recovered `return x + y;` and `return 2 * x;`.

Both decompilations used to emit `Invalid register alias name`. The CIL
profile has no syscall number register. In r2dq commit `6bdd8b0`, the
plugin reads the optional alias from the register profile. I rebuilt the
plugin and tested it with both methods. Neither emitted the diagnostic.
Older installed bundles can still print it.

With plugins disabled, radare2 6.2.7 printed `ERROR: Invalid pd subcommand`
for the C# request and returned exit code zero. R2REA recognizes that stderr
diagnostic as a rejected command and preserves the process exit code. Run
`r2rea doctor --provider radare2` in the same environment to check for pdq.

This checks method discovery, MSIL disassembly and basic arithmetic.
Generics, async state machines, exception handling and project export
have no parity claim from this sample. Compare reconstructed C# with
the recorded CIL and metadata before drawing conclusions.

## Canonical operation names

Fixed on radare2 `master` in `812d0aac5084b072860339377f09690c021c8348`.
The architecture formatter returned `uccall`, but its parser looked for
`ucccall` and returned an unknown operation for the canonical spelling.
The architecture and analysis parsers now agree on the formatter's output.
The round-trip regression lives in `test/unit/test_asm_code.c`. After a
rebuild, `make -C test/unit test_asm_code` and
`./test/unit/bin/test_asm_code` passed all 18 tests.

## Signed stack changes in instruction JSON

Fixed on radare2 `master` in `f545e4a4d99f8991d6d9657e1ca9b10ba4ba8e71`.
While inspecting the one-instruction ELF fixture, R2REA encountered a
stack change larger than JavaScript's safe integer range. The serializer
in `libr/core/cmd_anal.inc.c` wrote a signed field as unsigned. For an
x86-64 return instruction, this command now prints `-8` instead of
`18446744073709551608`.

```sh
r2 -qN -a x86 -b64 -c 'aoj 1~{[0].stackptr}' 'hex://c3'
```

The regression in `test/db/cmd/cmd_ao` passed. The run with
`COLORTERM=truecolor r2r -u -C test db/cmd/cmd_ao` had 33 passes,
six skips and no failures. R2REA commit `d3ec94734` validates the
addresses and sizes it consumes independently of this optional field so
older engines can still report the instruction. Raw evidence is preserved.

## DWARF

R2REA commit `19674f31d` separates the imported records, the source
mappings and the combined type database. The same operations work with
`r2rea inspect-with-radare2 FILE OPERATION` and MCP `inspect_with_radare2`.
The original command output stays in `normalized_result.stdout`.

| Question                                                          | R2REA operation              | radare2            | How to read the result                                                                                                                               |
| ----------------------------------------------------------------- | ---------------------------- | ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| What did r2 import for this file?                                 | `dwarf`                      | `k anal/dwarf/*`   | Text records for functions, signatures, parameters, locals, globals, types and locations. These are r2's interpretation of the entries it processed. |
| Which source files and lines are referenced?                      | `dwarf_files`, `dwarf_lines` | `idxj`, `idj`      | Source paths and address-to-line mappings. Local source text can appear when the referenced file is readable.                                        |
| What return type and parameters did r2 associate with a function? | `signatures`                 | `tfj`              | Use `tfj NAME` for one entry. Use the imported `typed_name` when it differs from the original name.                                                  |
| What is the layout of a type?                                     | `structures`, `unions`       | `tsj`, `tuj`       | Check member types, offsets and sizes. Use `tsj NAME` for one structure.                                                                             |
| Which other types are known?                                      | `types`, `typedefs`, `enums` | `tj`, `ttj`, `tej` | Basic types, aliases and enum values can include built-ins, library declarations and imported types.                                                 |

For a specific lookup, use the original file again. For example,
`r2rea execute-radare2-command ./program 'tfj distance'` returns one
signature. Check the debug records first. The type database can supply
default calling conventions, parameter locations and return registers.
These values alone do not prove what the compiler emitted.

### What the sample established

On macOS arm64, I compiled this example with Clang, debug information and
optimizations disabled. The Mach-O check opened the DWARF file **inside**
the dSYM directly.

```c
struct R2Point { int x; int y; };
struct R2Point origin = { 7, 3 };
int distance(struct R2Point point) { int delta = point.x - point.y; return delta; }
int main(void) { return distance(origin); }
```

- `fcn.distance.csig` contained `int distance(R2Point point);`. The
  parameter record named `point` and the local record named `delta`.
  The global at `0x100004000` was `origin` of type `R2Point`.
- `tfj distance` reported an `int` return and one `R2Point` parameter.
  `tsj R2Point` reported two four-byte integers, `x` at offset 0 and
  `y` at offset 4. The full structure list also included `NSString`.
- `idxj` named the source file. `idj` reported address and line records
  and drew text from the local source. Preserve the identities of the
  binary, companion debug file and source separately. The input digest
  covers only the selected file.
- On radare2's `bins/elf/dwarf3_many_comp_units.elf` fixture, the
  constructor was available as `Dog_Dog_`. Its first argument was
  `Dog * const this`. Preserve the source name and the lookup key when
  correlating results across compilation units.

### Fixes on radare2 master

- `bce5ad0227` fixed `tfcj NAME`. It printed the entire C list even when
  given a single name. It now shares the JSON formatter with `tfj`.
  I checked that both the named and full views agree.
- `cead14b14b` fixed missing signatures. `tfj` and `tfcj` now return
  `null` with a failed command status for an unknown or non-function
  name. `tfc` also reports the error. Previously the formatter could
  invent an empty `void` declaration. An exact recovered argument row
  remains usable even if no complete declaration exists.
- `60b8f4cf50` resolves absolute ELF RELA references on a private copy
  of uncompressed DWARF sections in x86-64 and AArch64 relocatable
  objects. Before the fix a Clang object had source lines but lost
  `distance` and `R2Point`, and the global name was the compiler version.
  Unresolved string offsets pointed at the first string. The fix uses
  section offsets for debug references and addresses for code and data.

The type and command regression run passed 392 tests with one skip.
After the ELF change, rebuilding `test_dwarf_info`, `test_dwarf_integration`
and `test_dwarf` against current headers gave 26 passes. The DWARF command
suite passed 19 tests with one skip. The new unit case uses an in-memory
copy of an existing fixture and checks the original bytes.

To repeat the object check, save the sample as `dwarf.c` and run

```sh
clang -target x86_64-unknown-linux-gnu -gdwarf-4 -O0 -c dwarf.c -o dwarf.o
r2rea inspect-with-radare2 ./dwarf.o dwarf
r2rea execute-radare2-command ./dwarf.o 'tsj R2Point'
```

I also checked `aarch64-unknown-linux-gnu`, both DWARF 4 and 5, and
`bin.relocs.apply` on and off. All eight combinations recovered the
signature, local, global, structure and line data. File hashes stayed
unchanged. The CLI and stdio MCP server both returned imported records.

### Source lines by address

Use `r2rea inspect-with-radare2 ./program dwarf_units` for compilation-unit
paths (`CLuj`). For a virtual address from the line table, use
`r2rea inspect-with-radare2 ./program source_line --address 0x8000040`
with the actual address. This requests `CLj.` at that address. The result
can include multiple matching mappings. An empty array means no exact
mapping was returned. Local text may differ from the build. Only request
source lookup when the referenced local paths are appropriate to read.

Two more fixes on radare2 master came from testing this workflow.

- `af1aaf0490` makes `CLj ADDRESS` and `CLj. @ ADDRESS` honor the
  selected address. Previously they returned unrelated rows and could
  duplicate the selected row. The first lookup of an existing source
  file now includes the line text when available. Subsequent lookups
  no longer return the filename in the text field. The command and
  DWARF regressions passed 206 tests with two skips.
- `e32ece1f16` fixes the shared line reader so it recognizes a final
  line without a trailing newline and preserves empty lines. The utility
  run passed 33 tests. The command, core note and DWARF regressions passed
  49 tests with one skip.

On older engines verify each returned address and the source text before
using a result. The sample x86-64 ELF object returned exactly the line
defining `distance` at `0x8000040` and an empty array at an unmapped address.

### Remaining coverage

The records above are a projection. They cannot establish that every
debug information entry was processed. Split DWARF, automatic companion
matching, inlined ranges and optimized location lists still need separate
checks. For these cases keep the compilation unit, file identity, load
address, active address range and any missing location information with
the observation. Avoid treating a missing record as evidence that the
program has no corresponding variable or type. The ELF fix does not
cover every relocation family or compressed relocatable debug sections.

## Saved ELF images and cores

Use `inspect_with_radare2` on a local ELF file. `header_fields` uses
`iHj`, `segments` uses `iSSj`, `maps` uses `omj` and `section_headers`
uses `iSj`. These views complement `file_headers`, `imports`, `symbols`,
`libraries` and `relocations`. Keep file offsets, loader addresses and
recorded addresses distinct. Loader maps can include zero-filled regions.

For a saved ELF core, `section_headers` reports register section ranges
for supported architectures. A mapping name from NT_FILE is historical.
R2REA's local `inspect_elf_notes` reader decodes note metadata, including
the signal number, errno and code. Neither view identifies a live process.

Radare2 master commit `83698cc3a4` exposes the recorded NT_SIGINFO
descriptor as a read-only `.note.siginfo` section. The loader used to skip
that descriptor. It can occur without a thread note, so the new entry has
no inferred thread ID. The regression covers a valid descriptor and one
too short for the three common fields. All 15 core tests passed, including
the existing fixture with a 128-byte descriptor at file offset 1548.

The CLI returned the expected segments, maps, thread sections and signal
note on synthetic ELF files. Missing memory, unavailable register layouts
and partial notes remain possible. These separate views do not reproduce the
old combined pwntools report, its exact output schema or its derived PLT
model. No target execution is needed.

R2REA commit `8ca3c814f` removes both Python bridges and their settings,
package entries and CI jobs. The replacement operations in `9fedfb5e4`
and the source lookup in `30a2549fc` were checked through the CLI and
a running MCP server. The server returned the expected section names,
map path, load segment, ELF class, compilation unit and source line from
local test files. This verifies file inspection only. Native and remote
debugger sessions, live call tracing and debugger-specific register
interpretations remain outside this coverage.

## Local findings

- **6502 decoder width.** `Laj` reports an 8-bit decoder. The inherited
  firmware hint used 16 bits. R2REA commit `f9acadb52` corrects the hint and
  checks it independently of the address width.
- **r2frida registration.** `r2pm -l` listed the package here, but `oLj`
  had no `frida` entry. Doctor uses the running engine's I/O registry and
  reports `not listed`. The cause of the local discrepancy is unconfirmed.
  No live process was opened and no plugin was installed or changed.
- **SquashFS.** `Lmj` listed the built-in `squashfs` driver. The separate
  `fs-squash` package registers as `squash`. Doctor reports them separately
  so a missing optional package does not hide built-in support.

## EVM interface inference

Run `r2 -a evm -b 32 -qc aeEj runtime.bin` on deployed code. The text
form is `aeE`. R2REA exposes the JSON form through `evm_interface`.
The analysis is local and static. It does not need an RPC endpoint,
a selector service, a WASM interpreter or an account.

- `4773181402` fixes EVM ESIL stack slots, copies, swaps and jump operands.
  Each slot has four 64-bit limbs. The program counter remains 32 bits.
- `19a6bb4919` adds a symbolic stack walk over radare2 instruction boundaries.
  It follows selector tests, shared argument decoders and value guards.
  It distinguishes reads, writes and successful paths that accept value.
  Arithmetic on symbolic words is deliberately separate from concrete ESIL.
  Full 256-bit arithmetic remains outside this analysis.
- `e0e49e4f42` recognizes fixed-width byte arrays from left-aligned ABI
  masks, including masks built with shifts or bitwise complements. Signed
  division and remainder suggest `int256`. Subtracting a word from itself
  no longer suggests an unsigned integer.

R2REA commit `e4f166dad` records the resulting JSON, command, completion
status and limitations through the shared CLI and MCP inspection path.

I checked Solidity 0.8.30 with the optimizer on and off, using the
standard and IR pipelines. All four versions produced these candidates.

| Solidity declaration   | Selector     | Inferred arguments | Mutability |
| ---------------------- | ------------ | ------------------ | ---------- |
| `plus(uint16,uint256)` | `0x5e6f24d3` | uint16, uint256    | pure       |
| `flag(bool)`           | `0xa92a4c3b` | bool               | view       |
| `set(address,int32)`   | `0xc71cc9f5` | address, int32     | nonpayable |
| `pay()`                | `0x1b9265b8` | none observed      | payable    |
| `text(string)`         | `0x174e6c98` | dynamic            | pure       |

A second contract exercised five more functions in the same four builds.
All produced the following candidates. I also checked the optimized IR
build with `r2rea inspect-with-radare2 types11 evm_interface --json`.

| Solidity declaration                | Selector     | Inferred arguments      | Mutability |
| ----------------------------------- | ------------ | ----------------------- | ---------- |
| `fixedBytes(bytes4,bytes8,bytes24)` | `0x6213857e` | bytes4, bytes8, bytes24 | pure       |
| `signed(int256,int256)`             | `0x7af91e2e` | int256, int256          | pure       |
| `cast(uint8,int8,uint128)`          | `0x636309bc` | uint8, int8, uint128    | pure       |
| `echo(bytes32)`                     | `0xb5531d21` | word                    | pure       |
| `time()`                            | `0x16ada547` | none observed           | view       |

The echo method returns the input unchanged. A 32-byte value has no
padding to check, so the bytecode leaves the declared type ambiguous.

On the optimized standard build EVMole reported `bytes` for the
string and `view` for both pure methods. The source establishes the
declared types for this comparison. EVMole's internal adapter remains
outside the R2REA catalog. It still handles additional input carriers
and dispatch patterns. The new operation always uses radare2.

Offsets are relative to the runtime start, including fallthrough entries.
ABI checks take precedence over casts in the body. A 160-bit mask can
also mean uint160. An arithmetic word suggests uint256. Strings, arrays,
tuples, unused arguments, proxies, indirect dispatch and fallback functions
need more evidence. Source mutability can be more permissive than the
observed behavior. A payable function can also write state.

`partial` flags unresolved operations, dynamic jumps, incomplete code
and exhausted traversal budgets. The walk tracks 128 stack words,
64 pending paths and 64 argument slots, with up to 32768 steps per walk
and 1048576 across the contract. A false flag only describes paths the
analyzer recognized. It does not certify an exhaustive ABI.

## Java classes and JARs

- radare2 `91ea369b22` makes `java prototypes j` valid JSON and attributes
  constructors and fields to the declaring class. `f64ac7aef3` corrects
  the JVM arithmetic classification and distinguishes signed right shifts.
- radare2 `f9ef556309` replaces the ZIP reader stub. Directory listings and
  member reads use the same archive offset. A fresh command reopens the
  archive and decodes the prefix up to the requested member offset.
  The current plugin buffers the archive map. Use occurrence selection
  for duplicate names and for persistent extraction.
- r2dq `6452da9` uses class descriptors by code address and lifts JVM stack
  expressions into Java. The older plugin returned zero for an integer sum.
  Check the build that radare2 actually loads. A previously installed
  plugin may predate this change.

I compiled two classes locally with javac and checked arithmetic, a string,
a call, a conditional, an array read and a constructor with a private
r2dq build. The class selected from a JAR by occurrence ID was identical
to the original. R2REA read the same 414 bytes in two ZIP pages at offsets
0 and 256. Method output is pseudocode. Values crossing basic blocks,
exceptions, complex stack manipulation and invokedynamic remain incomplete.
This workflow uses local class files and has no GUI project lifecycle.

## Binary resources

Radare2 `a50b68a30a` adds `iurj index [offset]` to read a block by the
index in `iuj`. It shares the resource buffer and decoding option with
`rabin2 -xu`. Selection by index avoids confusing an ID with a numeric
name. R2REA exposes `resources` and `resource_read`. Pages are 4096 bytes
before hex encoding. Check `bin.resraw` when comparing raw and decoded
data. A decoder may materialize a resource before paging it.

I compared the reassembled bytes with `rabin2 -xu -o` exports from
radare2-testbins. All four were identical.

| File                           | Resource index | Bytes |
| ------------------------------ | -------------: | ----: |
| `pe/resource.exe`              |              0 |    32 |
| `mach0/AppIOSEntitlements.ios` |              0 |  1888 |
| `elf/gnome-extensions`         |              0 | 18632 |
| `elf/gnome-extensions`         |              1 |  2984 |

## Universal Mach-O slices

Radare2 master commit `94decb38a4` adds FAT64 and swapped-endian FAT
support and reports the full CPU type, subtype, alignment exponent and
hidden-row flag in `iaj` and `rabin2 -Aj`. R2REA commit `2024ac4c1` runs the latter from PATH
without Xcode. Earlier builds can omit fields or miss a hidden ARM64
entry. R2REA checks the rows against the FAT table and reports a conflict
if they disagree. Keep the high subtype bits for ABI selection.

I checked the three slices of macOS `/bin/ls` with `slices` and
`inspect-artifact`. Both showed x86_64, arm64e and arm64e.x1.
The extracted arm64e.x1 slice matched all 88,672 bytes starting at
file offset 163,840. A synthetic one-slice file for a foreign architecture
also passed through the CLI.

## Property lists, manifests and signing details

- Radare2 `89501d1cb9` adds UTF-8 XML to `pFBj` and fixes binary plist
  dates and real number precision. Earlier builds accepted only binary
  plists. JSON conversion loses some type distinctions. Inspect the
  original bytes if the distinction between a date and a string matters.
- `pFAj` reads compiled Android XML. I compared the root manifest of
  `dex/org.radare.radare2installer.apk` through radare2's ZIP reader with
  the separately extracted file. Both produced the same tree. This view
  does not resolve references against the application's resource table.
- Radare2 `3da21b16b4` exposes the primary Mach-O CodeDirectory in `iCj`
  even without entitlements. Earlier builds could return an empty object
  for a signed file. The identifier and CDHash matched Apple's tool on
  the arm64e slice of `/bin/ls`, `AppIOSEntitlements.ios`, `ls-m1` and
  `hello-macos-arm64-chained`. The latter has no entitlements. The UUID
  from `ik info/uuid.0` matched the one in `iCj` for the same slice.
  Alternative CodeDirectories, certificate authorities, trusted timestamps
  and designated requirements still need separate coverage.
- On PE, `iCj` returned Authenticode certificates for `pe/signature.exe`.
  `iIj` distinguished this fixture from the unsigned `pe/resource.exe`.
  Neither a signature record nor a CDHash proves that the binary is
  trusted or that the signed content matches.

### Mach-O inventory and exact slice selection

- `0ebceffe98` fixes the spurious missing-signature error from `rabin2 -Tj`
  for a Mach-O without entitlements. In the JSON result, `signature.signing`
  distinguishes a recognized unsigned slice from an unreported state.
- `a422826562` adds `rabin2 -f @offset` for slices sharing an architecture
  and bit width. Use the physical file offset from `rabin2 -Aj`. The JSON
  `subbin` object records the selected range. A missing or ambiguous offset
  fails. The compatibility reader checks both offset and size before
  associating names or UUIDs with a slice.
- `5e4ca1f459` preserves the original Mach-O import symbol in `rawname`
  when the display name differs. For example, the Objective-C class and
  metaclass can both appear as `NSObject`. The raw symbols remain distinct.
  Look for `rawname` in `imports` or `rabin2 -ij` before using `name`.

I compared the primary hash against the selected bytes on all three
slices of `/bin/ls`. The UUIDs and import and export inventories also
matched the selected ranges through the R2REA compatibility reader.
For example, the arm64e and arm64e.x1 rows on this machine had the same
size and distinct UUIDs. To repeat the check, substitute an offset from
the first command into the second.

```sh
rabin2 -Aj /bin/ls
rabin2 -f @65536 -jEiT /bin/ls
```

The public CLI and MCP views use radare2. The internal macOS report can
supplement the symbol inventory with `dyld_info` for source libraries,
chained bind addends and renamed re-exports. Its separate signing report
retains `codesign` for certificate and requirement details. The typed
plist reader uses the original bytes for binary and supported XML
plists, preserving large integers, dates and data. It still uses
`plutil` for legacy conversions including OpenStep. A separate internal
Swift name reader still uses `swift-demangle`. These compatibility paths
are outside the public catalog.

### Verification with radare2 5e4ca1f459

A clean build passed 506 tests across the Mach-O, PE signature, Android
XML, print, information JSON and rabin2 suites. The only test marked
broken was `rabin2 -x pemixed.exe`. On `pe/pemixed.exe`, `rabin2 -Aj`
listed one 32-bit CIL image and `-x` exited with status 1. The mixed-PE
extractor's format check is disabled in `libr/bin/p/bin_xtr_pemixed.c`.
Splitting a mixed image into DOS, native and managed parts remains
outside the verified PE resource and Authenticode coverage.

R2REA commit `b4567e0b2` reports a missing root Android manifest as a
rejected read. I also checked malformed AXML and XML plists. Both errors
can appear on stderr even when radare2 returns exit code zero.

## Recursive archive extraction

Unblob recognizes embedded formats and recursively publishes extracted
files and reports. The R2REA catalog uses radare2 magic searches, mounted
directory listings, member reads and individual artifact extraction.
The internal Unblob adapter remains outside the catalog while recursive
export, nested member provenance and partial failure reporting still
need comparison. A signature hit alone does not establish a valid archive.

## Native project files

The persistent radare2 session uses binary `.rprj` files through `prj save`
and sandboxed `prj load`. A local MCP round trip verified the RPRJ header,
flag and comment restoration, refusal of a malformed input, and preservation
of an existing save destination. The selected artifact is supplied again
when starting a session. Project loading follows the native radare2 format
and the version installed by the caller.
