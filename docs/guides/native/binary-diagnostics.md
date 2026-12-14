# Offline binary diagnostics

Use radare2 to inspect an ELF image without launching it. Start with the
headers, then choose the view that answers your question.

```sh
r2rea inspect-with-radare2 ./program file_headers
r2rea inspect-with-radare2 ./program header_fields
r2rea inspect-with-radare2 ./program segments
r2rea inspect-with-radare2 ./program section_headers
```

In MCP, call `inspect_with_radare2` with the file's absolute `path` and
one `operation` per request. Use `symbols`, `imports`, `exports`,
`libraries` and `relocations` to explore individual tables. A stripped
image can have few symbols. File offsets, section-relative offsets and
virtual addresses use different origins. Keep the original value alongside
the view that reported it.

For a file built with debug information, try `dwarf_units` and
`dwarf_lines`. Pick an address from the line table to look up one record.

```sh
r2rea inspect-with-radare2 ./program source_line --address 0x8000040
```

The example address is specific to one build. Source text can come from
a local file referenced by the debug data. Check that the source matches
the build before relying on the text. See [DWARF findings](../../../R2FOLLOWUPS.md#dwarf)
and [saved ELF cores](recorded-crashes.md) for coverage and limitations.

## PE header admission

The PE import, resource and native export readers share a header reader.
It checks the fields that the Windows loader uses and reports suspicious
values in `header_anomalies`.

| `code`                                  | Declaration                                                                                          | Read as                                                                                                             |
| --------------------------------------- | ---------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `optional_header_size_below_fields`     | `SizeOfOptionalHeader` ends before the fixed fields or data directories                              | Fields at their fixed offsets; the value only locates the section table                                             |
| `directory_count_above_maximum`         | `NumberOfRvaAndSizes` above 16                                                                       | The first 16 directories                                                                                            |
| `size_of_headers_inconsistent`          | `SizeOfHeaders` before the section table end or past the file                                        | Headers at their declared offsets; only file-backed header bytes are mapped                                         |
| `directory_size_below_structure`        | A directory `Size` below the structure read at its RVA (export, import, delay import, TLS, resource) | The structure at its RVA; import descriptors to the null terminator; the resource tree within its file-backed bytes |
| `directory_size_past_file_backed_bytes` | A resource directory `Size` past its file-backed bytes                                               | The tree within those bytes                                                                                         |

DOS page and load-module fields do not affect PE admission, and a `PE\0\0`
signature at `e_lfanew` declares the image. One exception: a valid DOS
relocation table (starting at or after byte 28, with valid page fields) that
covers `e_lfanew` owns those bytes as DOS data, even when they point at a PE
signature. A table that describes no DOS load module does not. A pointer whose
bytes name no Windows header is `unsupported_target` while the DOS module is
valid and a malformed target otherwise. A data directory with a
zero RVA is absent. Section raw bytes that overlap the headers or other
sections are layout facts, and every reader maps RVAs through the same
file-backed section content. A read is refused only when the operation needs
the bytes and they are unmapped, ambiguously mapped or past the file end, as a
malformed target. Windows headers that overlap the 64-byte DOS header
(`e_lfanew` below 64), section tables or required section bytes past the file
end, and section ranges that overflow the address width remain refused by
every reader. Static inspection does not establish that Windows would load the
image.

Every static PE result reports the optional-header `image_base` once, as a hex
VA. Location fields name their space: `rva` is relative to the image base,
`va` (or a `_va` suffix) is the image base plus that RVA and is what provider
tools such as `xrefs` accept, and `file_offset` or a `location` range is bytes
in the file. Import rows carry `iat_va` beside `iat_rva`. Export rows keep
`address` as the VA name they have always used.

## Portable PE resources

`inspect_pe_resources` / `inspect-pe-resources` inspects an explicit PE32 or
PE32+ file without an active target, native engine, Python, or Windows SDK:

```sh
r2rea inspect-pe-resources ./selected.exe --json
```

```json
{
  "name": "inspect_pe_resources",
  "arguments": { "path": "/artifacts/selected.exe" }
}
```

With `detail` omitted, complete Evidence is returned when it fits the
[agent result budget](../../reference/limits-and-recovery.md#agent-result-budget).
A larger resource tree, such as a stock `explorer.exe`, returns the retained
summary instead: artifact identity, format, machine, the resource directory,
coverage, directory, resource and icon-group counts, and resource counts by
type and by language in first-seen order. Each count list keeps at most 8,192
serialized bytes of rows and counts the rest in `omitted`.
`detail: "complete"` always returns everything. The CLI accepts
`--detail summary --evidence_output /absolute/path/resources.json` to save the
complete Evidence and print the summary. `inspect_analysis_view` kind
`evidence-json` pages the complete record without reopening the image.

The complete Evidence identifies the stable artifact snapshot by path, byte
count and SHA-256. Resources retain separate type, name and language identities:
numeric IDs are distinct from UTF-16 names, whose original bytes are also
reported. Directory headers, entries, data entries and payloads retain original
file offsets and lengths. Each opaque payload has its own SHA-256; code page and
reserved data-entry fields are preserved. The complete inventory requires
numeric IDs to appear in ascending order within each directory. REA inventories
named siblings in their stored order and identifies names by their exact UTF-16
bytes. Named-entry ordering varies across producers.

Every `directories[]` row retains its identity `path` and the matching incoming
`entry_locations`: both are empty for the root, then contain the type and
optionally the name. Empty branches keep these identities even when they have
no payload leaves. Shared directory bytes produce a row for each incoming path,
with the original directory range and each path's own entry locations. These
rows are included in the metadata budget. A present empty root remains distinct
from an absent resource data directory (`directory: null`, `directories: []`).

RT_GROUP_ICON records expose original image descriptors and RT_ICON candidates.
A reference resolves only when an icon with the same numeric ID and language
exists. Missing references, other-language candidates and declared-size mismatch
remain explicit. Encoded dimensions are preserved (zero denotes 256 pixels).
This is static reference inspection; no image decoding, language fallback,
resource loading or selected-file execution occurs.

An absent resource data directory is a complete empty inventory. Headers follow
[PE header admission](#pe-header-admission). Truncated tables, cycles, duplicate sibling identities, unbacked or
ambiguous RVA mappings, nonidentical overlapping ranges and unsupported tree
shapes fail explicitly, rather than returning partial inventories. Exact shared
payload ranges are supported. The supported tree has three levels: type, name,
and language. Other resource payload formats remain opaque.

`max_file_bytes`, the [read allowance](../../reference/limits-and-recovery.md#static-reader-read-allowance) for headers, directories and resource
ranges, defaults to 64 MiB (maximum 512 MiB); `max_entries` defaults to
16384, the largest stock Windows resource image measured with headroom
(maximum 65536); `max_metadata_bytes` bounds the complete result and defaults
to 8 MiB (maximum 256 MiB). CLI options are `--max-file-bytes`,
`--max-entries` and `--max-metadata-bytes`. Exceeding any budget fails without
truncation.
Parser refusals report the exhausted limit and enforced maximum in
`details.reported_limits`.
Large Evidence envelopes may require a caller-configured MCP transport receive
buffer because envelope copies add overhead. Requests honor cancellation during
snapshot reading, directory traversal and payload hashing. The operation reads
regular files only and rejects symbolic links.

## Byte entropy triage

Entropy admission preserves the caller's spelling in `caller_input_path`. On
Windows, the selected regular file's case-only filesystem spelling is used
consistently in committed paths through both CLI and MCP. Symlink, junction and
short-name aliases are not replaced with a different path. General path
normalization remains lexical and does not probe source-discovered paths.

`inspect_byte_entropy` / `inspect-byte-entropy` profiles any local regular file
without an analysis engine, execution, extraction or network access.

```sh
r2rea inspect-byte-entropy ./firmware.bin --block-size 4096 --json
r2rea inspect-byte-entropy ./firmware.bin --offset 4096 --length 65536 --json
```

```json
{
  "name": "inspect_byte_entropy",
  "arguments": { "path": "/artifacts/firmware.bin", "detail": "summary" }
}
```

Complete Evidence includes `artifact` (original path, byte size and SHA-256),
`block_size`, `window`, `file_entropy`, `thresholds`, `blocks`, `runs` and
`limitations`. For a 4096-byte zero-filled file, the entropy fields are:

```json
{
  "block_size": 4096,
  "window": { "offset": 0, "length": 4096 },
  "file_entropy": 0,
  "thresholds": { "high": 7.2, "low": 1 },
  "blocks": [{ "offset": 0, "length": 4096, "entropy": 0 }],
  "runs": [{ "offset": 0, "length": 4096, "classification": "low" }]
}
```

Offsets and lengths are decimal byte counts. Blocks begin at the requested
`offset` (default zero); omitted `length` extends to EOF. Explicit windows past
EOF fail rather than silently clipping. The final block may be shorter.
`block_size` must be a power of two from 256 through 65536, default 4096. A
window may produce at most 32,768 block rows; larger requests fail before the
file scan with a capacity error. Its `details.limit` names `block_size` (range
256 to 65536, default 4096) while a larger block admits the window, else
`length`, whose maximum is 32,768 blocks of the selected `block_size`; page a
larger window with `offset` and `length`.
SHA-256 and `file_entropy` always cover the entire file, including when a window
is selected. Empty files and empty windows are accepted; empty entropy is zero
by convention. The tool reads the size the file reports. A file that reports size
0, such as a Linux `/proc` entry, returns no blocks with a limitation that the
result does not show the file is empty. File identity, size and timestamps are checked across the read;
detected changes produce an error rather than Evidence.

Shannon entropy is reported in bits per byte from 0 to 8, rounded to four decimal
places. Adjacent blocks with reported entropy at least 7.2 form `high` runs;
blocks at most 1.0 form `low` runs. Other blocks interrupt runs. Entropy does not
prove encryption, and this measure cannot distinguish encrypted from compressed
data. Small blocks can underestimate entropy; the result is a triage clue.

With `detail` omitted, complete Evidence is returned when it fits the
[agent result budget](../../reference/limits-and-recovery.md#agent-result-budget);
a larger result returns the summary instead. `detail: "summary"` always
returns the summary (the CLI also needs `--evidence_output PATH` to keep the
complete record), and `detail: "complete"` always returns every block inline.
The summary reports file entropy, thresholds, the selected window, block and run counts,
the first 64 runs in offset order with exact file offsets, and the ten longest
runs (ties ordered by file offset).

`inspect_analysis_view` pages the retained series by index, without rereading
the file:

```json
{
  "source": { "kind": "retained-evidence", "evidence_id": "ev_…" },
  "view": {
    "kind": "byte-entropy",
    "collection": "blocks",
    "offset": 2048,
    "limit": 256
  }
}
```

`collection` is `blocks` or `runs`; `limit` defaults to 256. Continue with
`coverage.next_offset`. Blocks are contiguous from the window start, so the
block at file offset `x` has index `(x - window.offset) / block_size`; run
boundaries are always block boundaries. On the CLI, add `--evidence_output
PATH` to keep the complete record and page it with an `evidence-file` source.

Reads use one block-sized buffer and a 256-entry histogram. Complete Evidence
can become very large because it includes one row per selected block, and
summary delivery still retains that full list. Use a shorter length or a
larger block size to reduce it. Full Evidence and its serialization require
memory proportional to the number of selected blocks. The 32,768-row ceiling bounds the actual retained block objects and
their serialized representation: a cap-sized run below produced 1,514,877
serialized bytes and increased V8 heap use by 21.2 MiB on the measured host.
The cap therefore bounds this output independently of file size; it is not a
portable process-memory guarantee. Narrow the window or increase block size to
reduce retained rows further.

Local service measurement (macOS arm64, Node 24.18.0, 100,000,000-byte file,
4096-byte blocks, file already in the OS cache): first process run took 1.113 s
wall / 1.148 s CPU with 145.3 MiB peak RSS; a second run in the same process took
1.015 s / 1.035 s CPU, with cumulative peak RSS 155.8 MiB. Each read 100,000,000
bytes and produced 24,415 blocks. Measurements include Evidence construction,
summary projection and JSON serialization, with no child processes. Complete
Evidence serialized to 1,122,303 bytes and its summary to 2,705 bytes. A
cap-sized 134,217,728-byte sparse file with 4096-byte blocks produced 32,768
rows and 1,514,877 serialized bytes; V8 heap use increased by 21.2 MiB and RSS
by 18.1 MiB in that process. This separate measurement used the same macOS
arm64 host and Node version. Cold disk I/O, token counts and an agent
investigation were not measured; there was no previous equivalent tool to
benchmark. These figures do not establish a portable peak-memory bound,
constant memory for retained Evidence or faster agent task completion.

## Portable native exports

`inspect_native_exports` / `inspect-native-exports` reads the export table of an
explicit PE or ELF image on any supported host, without an active target,
native engine, `objdump` or Windows SDK:

```sh
r2rea inspect-native-exports ./runtimes/linux-x64/native/libexample.so --json
```

```json
{
  "name": "inspect_native_exports",
  "arguments": { "path": "/artifacts/native/example.dll" }
}
```

The complete Evidence identifies the stable artifact snapshot by path, byte
count and SHA-256. Complete delivery remains the default. For a small initial
MCP reply, select `detail: "summary"`; this retains the complete Evidence and
returns artifact identity, table coverage and row counts. Use its
`normalized_result.parent_evidence_id` with `inspect_analysis_view`:

```json
{
  "source": {
    "kind": "retained-evidence",
    "evidence_id": "ev_<parent digest>"
  },
  "view": {
    "kind": "native-exports",
    "collection": "exports",
    "names": ["selected_name"],
    "fields": ["name"],
    "offset": 0,
    "limit": 32
  }
}
```

Names match exactly and preserve every same-name version or alias.
`name_prefixes` selects names that start with any listed prefix, for example
`["EVP_"]`; with `names`, both must match. Matching is case-sensitive and uses
the same identities as exact names: an ELF name that is not valid UTF-8 never
matches. `coverage.total` counts every matching row, so `limit: 1` returns a
count. Optional `indices` selects original row positions, intersecting a name
filter when both are supplied; empty filters select nothing. `source_index` always remains and,
with the parent ID, identifies the original export or issue row. Fields default
to the complete row; an empty field list returns only its identity. ELF `name`
selection also returns raw-byte and encoding qualifications. Fields from the
other format are rejected. `collection: "issues"` pages the complete diagnostic
records, with optional original indices. Offset and limit default to 0 and 64
and apply to matching rows in original order.

View `coverage` describes the selected page; `summary.coverage` or
`exports.coverage` preserves source-table coverage. An exhausted or empty page
does not make a partial source complete. Retained views never reopen the file.
The CLI uses the same projector and requires a durable bundle for a summary:

```sh
r2rea inspect-native-exports ./libexample.so --detail summary --evidence_output ./exports.bundle.json --json
# Pass the summary's parent ID and the same view as JSON to inspect-analysis-view,
# together with --evidence-bundle ./exports.bundle.json.
```

- PE rows reproduce the export directory: each used export-address-table slot
  with its biased `ordinal` (`OrdinalBase` plus the slot index), one row per
  name (aliases share an ordinal), `rva` as the slot stores it, `address`
  as the preferred-base virtual address (image base plus `rva`), or
  `forwarder` text when the slot forwards to another DLL; a forwarder's `rva`
  locates that text. Unused zero-address slots are omitted;
  ordinal-only exports have a null `name`. The name-ordinal table stores an
  unbiased 16-bit EAT index; reported biased ordinals may exceed 16 bits. The
  directory's DLL name, ordinal base and timestamp are reported, and an image
  without an export directory is a complete empty inventory.
- ELF rows list defined `.dynsym` symbols with global, weak or GNU-unique
  binding and default or protected visibility. Each row keeps `value`
  (`st_value` as stored; bit 0 marks Thumb code on 32-bit ARM), `size`, `type`,
  `binding` and `visibility` (`"default"` or `"protected"`). ELF string tables do
  not declare a text encoding. Names that
  contain non-ASCII bytes are decoded as UTF-8 when those bytes form valid
  UTF-8; `name_utf8_decodable` records whether the non-ASCII name bytes are
  valid UTF-8 and `name_bytes_base64` retains those exact bytes (`null` for
  ASCII names). When they are not valid UTF-8, `name` uses a byte-preserving
  Latin-1 mapping and the raw bytes remain available. `version` is null for an
  unversioned symbol. A versioned
  symbol reports its GNU index, a name resolved from `.gnu.version_d` or
  `.gnu.version_r`, the corresponding `name_bytes_base64` and
  `name_utf8_decodable` facts (both null when the version name is unresolved),
  and the `hidden` flag from `.gnu.version`.
  Version names use the same UTF-8-when-valid, otherwise byte-preserving
  Latin-1 display mapping as symbol names; ELF does not declare either
  string's text encoding. `"unknown"`
  means the symbol-version table could not be read. A hidden version is not
  the default version that a by-name `dlsym` lookup selects.
  Definition names take precedence when both tables name the same index.
  A selected name that cannot be read remains unknown. An incomplete chain
  leaves earlier names unknown when its unread records could replace them.

Unreadable names, out-of-range name ordinals and unreadable forwarders are
listed in `issues`, their entries are not reported, and coverage is `partial`.
A PE export directory `Size` below its 40-byte table is read at its RVA and
reported in `header_anomalies`; `Size` still bounds forwarder strings. See
[PE header admission](#pe-header-admission).
PE export tables and strings use file-backed headers and declared section
content. A name's terminating NUL must also fit within those mapped bytes.
PE export names are bounded null-terminated byte strings and may continue
across adjacent file-backed section mappings when the virtual bytes are
unambiguous. Gaps, zero-fill and conflicting mappings remain unreadable names.
Unresolved symbol versions keep their rows: the version name is null when no
definition or requirement names the index, and `version` is
`"unknown"` when the version table cannot be read; coverage is likewise
`partial`. A dynamic symbol table without its null entry is malformed.
Entry 0 is the reserved undefined symbol: `st_info`, `st_other`, `st_shndx`,
`st_value` and `st_size` must be zero, and any other value rejects the table.
The gABI also requires `st_name` to be zero. A nonzero `st_name` with those
fields zero does not define an export: the entry is skipped, coverage stays
complete, and `limitations` records the name offset.

When `SHT_DYNSYM` is absent, including an ELF with no section headers, the
reader locates symbols and strings through `PT_DYNAMIC` and their file-backed
`PT_LOAD` mappings. `DT_HASH` or a nonempty `DT_GNU_HASH` supplies the symbol
count; if both supply a count, they must agree. A missing hash table or empty
GNU buckets without a SysV count leaves coverage `unsupported`, because the
complete symbol inventory is unknown. Unmapped, conflicting or truncated
table ranges are refused.

The dynamic fallback retains readable `DT_VERSYM` indices and hidden flags,
but does not decode names from `DT_VERDEF` or `DT_VERNEED`. Versioned exports
therefore retain their rows with null version names and `partial` coverage;
an unreadable `DT_VERSYM` retains `version: "unknown"`. Section-backed version
names continue to use the tables described above. A present section directory
with neither a dynamic symbol table nor a dynamic segment reports a complete
empty inventory. Mach-O exports are reported by `inspect_macho`.

ELF export tables marked `SHF_COMPRESSED` are not decompressed. A compressed
dynamic symbol table or its string table reports `unsupported` coverage rather
than treating stored bytes as symbols or names. Compressed version tables or
their string tables keep readable export rows with `partial` coverage and
unresolved versions. When version definition storage is compressed, requirement
names also remain unknown because unseen definitions may override them.

`max_file_bytes`, the [read allowance](../../reference/limits-and-recovery.md#static-reader-read-allowance), defaults to 256 MiB (maximum 512 MiB;
CLI `--max-file-bytes`); files up to 512 MiB are admitted whatever their size.
Export directories in PE headers are read like those in sections. An export or
dynamic symbol table above `max_entries` (default 262144, CLI `--max-entries`),
more rows than `max_entries`, or more retained names than `max_text_bytes`
(default 16 MiB) fails without partial success; the refusal's `details.limit`
names the control to raise. `max_structure_bytes` (default 16 MiB) bounds each
header, section and dynamic table read. Export rows do not establish that a symbol is reachable, safe to call
or loaded at runtime.

## Portable ELF dependencies

`inspect_elf_dependencies` / `inspect-elf-dependencies` reads the load-time
dynamic-dependency inventory of an explicit ELF32/ELF64 `ET_EXEC` or `ET_DYN`
image on any supported host, without executing it, invoking the dynamic
loader, or opening a disassembler:

```sh
r2rea inspect-elf-dependencies ./program --json
```

It reports needed libraries, search paths, symbol versions and versioned
imports. See [ELF dynamic dependencies](../../elf-dependencies.md).
