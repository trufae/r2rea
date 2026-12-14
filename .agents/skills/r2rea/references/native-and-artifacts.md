# Files and plugins

Use `execute_radare2_command` with a local path and one inspection command.
For repeated questions that need shared state, use `start_radare2_session`,
`radare2_command` and `close_radare2_session`. Check the plugin inventory in
`r2rea doctor --provider radare2 --json`. A loaded plugin alone cannot
identify a file. For an APK or IPA, select the matching member and architecture.

## Flutter and Dart AOT

Use r2flutter's `r2flutter -jH` on `libapp.so` or
`App.framework/App`. Preserve the snapshot hash, Dart version and version source.

## React Native and Hermes bytecode

Try `iIj` on the bundle. If it reports Hermes bytecode,
use r2hermes `pd:hf` for the function list. A plain JavaScript bundle can
have the same name.

## Unity

Use `inspect_il2cpp_metadata` or r2unity's `r2unity-ij` on
`global-metadata.dat`. Use `r2unity-cj` for classes or `r2unity-Sj` for
assemblies. Distinguish assets, managed assemblies and IL2CPP metadata.

## Custom layouts with r2hexpat patterns

r2hexpat's `hexpatj /path/to/format.hexpat` needs a
compatible, trusted pattern selected by the user. Record patterns and
companion files separately from the input digest. Missing or incompatible
patterns leave the layout unknown.

## YARA rules with r2yara

Use `inspect_with_radare2` with `yara_rules` to see which rules loaded.
For raw file matches use `yara_matches`. Only the names below
`Matching rules` are findings. Check stderr, completion and truncation.
Record the rule files separately. The target digest does not cover them.
For a trusted custom ruleset, use a fresh radare2 session and run `yr-*`,
`yr /path/to/format.yar`, `yrl` and `yrsq` in order. Close the session.
An empty inventory gives no coverage. Large files can be scanned in chunks.

## Embedded files and firmware regions

For a Binwalk-style inventory use `inspect_with_radare2` with
`operation: "file_regions"`. It runs `/mj` on raw bytes. Read `offset` as a
file offset and `info` as radare2's identification. `depth` records magic
rule recursion. Archive members and secondary headers can appear alongside
the container. Verify sizes against the format before selecting any range.
If the output is partial, preserve the original Evidence and check the
deadline and output budget. An empty array with a failed magic database
load provides no coverage.

For UBIFS, tar and ISO9660, pass a candidate's byte offset as `file_offset`
to `filesystem_list`. Set `filesystem` to `ubifs`, `tar` or `iso9660`. Start
at `/` and set `directory` for the next listing. A tar can match once per
member. Check the listing from the archive start before counting archives.
For `filesystem_read`, keep the image and `file_offset` fixed, select an
absolute `member` path and continue with `member_offset` from `next_offset`.
Verify the image digest stays the same before joining pages.

Use `compressed_stream` at a candidate `file_offset` for an LZ4 frame or
LZMA-Alone stream. A successful decode gives the input range
`[file_offset, file_offset + consumed)`. The decoded `size` and prefix in
`preview_hex` refer to the contents. A preview of an archive still needs
the complete decoded bytes for mounting. Do not mount the compressed bytes.

## Disk image forensics

Keep the image digest, `filesystem` and `file_offset` fixed. Use physical
image offsets for `filesystem_map`, `filesystem_owners` and `filesystem_carve`.
A map cell can combine several owners. Check the exact byte with
`disk_offset`. Compare a live path and a deleted ID using `filesystem_extents`.
An orphan is allocated without a known live owner. Slack belongs to
allocated blocks after EOF. An unwritten extent can read as zeros through
the file while the underlying storage still contains data.

Start with `filesystem_deleted` and retain the exact ID text. On ext,
try `directory_id: "0"` when the directory name is gone. Keep synthetic
names separate from recovered names. Use `filesystem_recover` with the
ID and check the returned `status`, `flags`, `available` and `size`. Report
a partial prefix even when the command completed. A `filesystem_carve` hit
in `area: "deleted"` can come from beyond a gap. Never join fragments across
that gap without independent evidence. Label contiguous recovery as heuristic.

Use `filesystem_versions` before `filesystem_version_read`. Pick the row by
`version_index` and recheck its source, identity and transaction on every
page. Each call creates a new mount, so its native reference expires.
For ext journal evidence, correlate `filesystem_journal` blocks, inodes
and names by sequence. Preserve conflicting or unresolved paths and report
any incomplete walks or unsupported views.

## Raw images

Establish the decoder and base address from caller inputs
or independent evidence. Check `omj` before translating a file offset.
For a loaded native image, use `inspect_native_load_image` to see the
file-backed maps. A file offset and an address can refer to different bytes.

## Radius2 symbolic execution

Run `r2rea doctor --provider radare2` to check whether the optional standalone
Radius2 executable reports a version from this terminal. Ask before changing
installed software. A reported version is evidence about the local executable.

For an analyst-supplied model result, open the exact binary in R2REA and verify
the digest, architecture, function address and relevant instruction bytes.
Use `procedure_info` and `read_function_instructions` for the static evidence.
Record the model's assumptions about input width, starting state and imports.
A satisfying case describes the model under those assumptions. Timeouts,
unsupported instructions and incomplete exploration leave paths unresolved.
Keep solver conclusions separate from observed instructions.
