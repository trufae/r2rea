<div id="native-ui-and-dispatch-investigation"></div>

# Native binary investigation

> This reference includes upstream REA workflows. For R2REA, start with
> [supported targets and setup](../../reference/supported-targets.md) and check `r2rea --help`.

Use a native provider to discover functions, inspect instructions and pseudocode,
follow references, and examine database types. Static resources and runtime
observation complement that analysis when they answer a specific question.

`inspect_macho` reports build platforms from the selected slice. Legacy
`LC_VERSION_MIN_IPHONEOS`, `LC_VERSION_MIN_TVOS` and
`LC_VERSION_MIN_WATCHOS` commands are interpreted with the Mach-O CPU type, so
Intel slices report simulator platforms while device CPU slices keep the
device platform. A chained-import row ending in `+0x...` is ambiguous in
dyld's text output: it may be an addend or part of a literal symbol name. REA
settles it with the name the slice's chained-fixup import table holds at the
row's ordinal: a row that is that name plus the suffix reports the name and
the suffix as `addend`, and a row equal to that name keeps the suffix in
`name`. When the table is unusable or names something else, REA keeps the full
expression in `raw_name`, sets `name` and `addend` to null, and marks
`name_status: "ambiguous"`; it does not synthesize a symbol identity.
Each import and export `name` is the exact symbol-table spelling, such as
`_main`; `runtime_name` is the derived name `dlsym` uses, such as `main`,
and is null when `name` is null.

## Start with a function

Open the file with `open_binary` and check `binary_session` for operations
available on the target. Record the file digest, load address and architecture.
Use a symbol or a procedure address from this file. Keep names and addresses
from different slices separate.

## Exact CLI selectors

Run `r2rea decompile --help` to check the available selectors. When a symbol
looks like a command-line option, use the equals form of the named option.
A file offset and a virtual address refer to different coordinate systems.

## Native instruction, call and type primitives

Use `inspect_with_radare2` for a single view. Start with `symbols` or
`exports`, then use a matching address for further inspection. For a binary
with DWARF data, use `dwarf` for imported records and `dwarf_lines` for source
locations. The combined type database can also contain user-supplied types.

See [raw image mapping](../../providers/raw-binary.md) for headerless files.
The following upstream reference sections cover additional formats and older
workflows. Check the advertised tools for the current session.

### Hopper analysis behavior

Hopper Evidence commits `analysis_profile.parameters.producer` as
`{ rea_version, sources_sha256 }`. It replaces the former
`function_dossier_coverage` marker. The source digest covers the packaged
`bridge/hopper_bridge.py` that REA launches; changing that script or the REA
release changes the profile digest and Evidence identity. A snapshot with the
earlier profile is refused with `evidence_integrity_mismatch` before starting
Hopper. Open the target without the old snapshot and save a fresh one; REA does
not rewrite the old file. A matching profile does not enable Hopper snapshot
replay: document observations remain live because Hopper has no revision token.

Producer identity is computed once per REA process, so restart REA after editing
packaged bridge files. Between releases, TypeScript-only edits within the same
REA version do not change this identity. Regenerate observations after such
development changes; the bridge digest does not fingerprint REA's TypeScript.

Cursor navigation returns the observed object start when Hopper snaps an interior
address; adjacent-object navigation rejects unmapped inputs and document ends.
Native API text rejects NUL characters and unpaired Unicode surrogates before
annotation changes. Renames preserve unselected label owners; use a batch with
all affected addresses to move or swap existing labels explicitly. Every rename
destination must be mapped, and native symbol names must fit Hopper's 1024 UTF-16
code-unit limit. Oversized names fail before any batch edits; bookmarks and
literal string results are not subject to that symbol-name limit. Rename success
requires exact final readback. New bookmarks must point into mapped memory;
existing legacy bookmarks outside it can still be removed.
String results read each native typed object's complete bytes, retain the original
provider display in `provider_value`, and report its encoding, byte length, and
termination. `encoding_status: inferred` distinguishes REA's decoding from an
observed source encoding. Hopper can split long literals into adjacent
unterminated objects; search matches each object's decoded bytes independently.
Undecodable objects retain native display text with `decoding.available: false`
and a reason, so one uncertain object does not block unrelated inspections.
Function dossiers and `trace_feature` string matches retain this same string
evidence, including decoding uncertainty; procedure matches keep their own
named observation fields without invented string qualifications. Tracing keeps
same-address search alternatives, including different string encodings, in their
original search order and shares one reference read per target address within
the call. Reference rows are emitted once per target address, preserving any
duplicates in the provider's observation. Native call edges retain
Hopper's partial `CallReference` classification and exact endpoints; detailed
reference flags remain unavailable rather than being invented. Caller and callee
procedure inventories come from independent Hopper APIs; REA retains observed
relationships but reports their completeness as unknown. In particular, a resolved
tail call observed in one direction does not prove that the reverse inventory is
complete. An empty Hopper inventory cannot establish that no such call exists.
No whole-binary reverse scan is performed.

For large native traces, `trace_feature` accepts `detail: "summary"`. It retains
the complete trace and returns counts and its parent Evidence ID. Use
`inspect_analysis_view` with that ID and `view: {kind: "native-feature-trace",
collection: "references", offset: 0, limit: 64}` to page the original rows;
`matches` and `unknowns` are separate collections. Matches accept an exact
`address`; references accept exact `source_address` and `target_address`
filters. Row indices refer to the retained collection, and page coverage does not establish provider discovery
completeness. `list_unknowns` pages the independently managed question heads.
In the one-shot CLI, `rea trace ... --detail summary --evidence_output PATH`
stores the trace and its linked source Evidence for later
`inspect-analysis-view` calls. This bundle does not include the CLI session's
Unknown registry; its original question texts remain available in the trace's
`unknowns` pages.
Regex searches use ECMAScript Unicode syntax in a cancellable worker with a
matching deadline and a worker old-generation heap. Deadline or cancellation
stops matching while leaving the Hopper API available. The deadline is
`REA_REGEX_MATCHING_DEADLINE_MS`, a positive decimal integer from 1 to
2147483647 ms. Unset uses 5000 ms. A larger value is refused because Node
schedules a delay past that signed 32-bit bound as 1 ms. Invalid values are
configuration errors and do not fall back to the default. The setting is read
from the environment that starts REA; changing that environment needs a restart.
In MCP, `regex.matching_deadline_ms` overrides the deadline for newly accepted
searches without restarting REA. A deadline failure names the effective
milliseconds, known source, default, and maximum. The worker old-generation heap
does not raise it. radare2 uses these same regex controls. Ghidra's Java
matcher does not. The worker
heap request is `REA_REGEX_WORKER_HEAP_REQUEST_MIB`, a decimal integer from
7 to 16384 MiB. Unset uses 128 MiB. A request below 7 MiB aborts the worker
during startup, and a larger value is refused. Invalid values are
configuration errors and do not fall back to 128. The setting is read from
the environment that starts REA, while MCP `regex.worker_heap_request_mib`
can override it for workers belonging to newly accepted searches. Use
`update_analysis_settings` for either runtime control; accepted work keeps its
budget. See the [analysis settings and recovery](../../reference/limits-and-recovery.md).
A heap failure names the effective request, known source, default, floor, and
maximum. A positive Node.js
`--max-old-space-size` on the process that starts
REA, including `NODE_OPTIONS`, overrides that request and sets the effective
heap. `--max-old-space-size-percentage` takes precedence over that flag in
either order. REA does not turn the percentage into a MiB, so the effective
heap stays unestablished instead of the worker heap request or the absolute flag.
The reported `NODE_OPTIONS` value is the process initial environment when that
block can be read. A later edit to the environment is not the value Node
applied, and an unreadable initial value leaves the effective heap
unestablished. The launch Node options are the initial command line on Linux
when that buffer still has a program entry, not a later edit to
`process.execArgv`. A preload can clear that array after V8 has applied the
flags. Setting `process.title` or `--title` overwrites the command line, so a
buffer without a program entry leaves the effective heap unestablished.
`--env-file` or `--env-file-if-exists` can supply `NODE_OPTIONS`
when the initial environment has none. That file is not part of the initial
environment block, so the effective heap stays unestablished instead of the
worker heap request. An initial `NODE_OPTIONS` is still used, because Node does
not let the file replace it. A positive `--max-heap-size`, including the
underscore form and launch `NODE_OPTIONS` on Node versions that allow it,
sets the total heap rather than the old generation and can be lower than the
worker heap request. The effective old generation stays unestablished while that
value is in effect. A zero or empty value clears it.
`--experimental-config-file` or `--experimental-default-config-file` can set
`nodeOptions`, including a heap percentage, from a file that is not read
back. The effective heap stays unestablished when either flag is present,
including when an absolute `--max-old-space-size` is also on the command
line or in the recovered `NODE_OPTIONS`. Node accepts the config path as
`=` or the next argument.
Literal mode retains Python Unicode full case folding, which can expand a
character into a sequence: for example, `ss` matches `ß`. This differs from
REA's Unicode simple case folding used by other native search providers and
Hopper regex mode.

## Bounded static traces

Hopper caller queries, incoming procedure references and function dossiers
reconcile reported reverse relationships with forward call observations. Each
standalone query or composed workflow scans the current document in pages of at
most 64 procedures and retains at most 4 MiB of encoded scan results. A composed
workflow reuses its own index and clears it when the workflow finishes. The
default cooperative scan budget is
2,000 ms; set `REA_HOPPER_CALLER_SCAN_BUDGET_MS` to a positive integer number of
milliseconds before starting REA to change the launch value, or use
`update_analysis_settings` with `hopper.caller_scan_budget_ms` for newly accepted
operations. The default limits additional
work on the serial Hopper bridge; larger documents may need a higher setting.
Results report the examined procedure count and any budget interruption.
An individual page, native caller list, and target instruction list each have
a 512 KiB encoded allowance. Hitting one reports the incomplete observation.
Cancellation is checked between pages, but cannot interrupt a Hopper API call
already executing; Hopper's native API itself materializes its reference arrays
before REA can bound their copies. Hopper exposes no document revision token, so scans are not
reused across workflows and coverage and consistency during a live scan remain
unknown even when every procedure was examined.
Hopper observations are re-observed rather than replayed from snapshots because
the provider has no document revision token. Safe observations may still be
retained as Evidence.

`trace_native_ui_action` / `rea trace-native-ui-action <target> <seed>` accepts
one authored selector/object ID, native symbol or exact function address. It
joins UI wiring to uniquely matched class/selector implementations and follows
bounded typed call references. Direct references, resolved indirect references,
ambiguous candidates, inferred untyped provider callees and targetless call
sites remain distinct. A static route does not establish runtime reachability.
Swift/closure dispatch requires resolved static references; unavailable ABI
forms remain unknown.

Encoded Objective-C method records retain their own locations in dispatch
Evidence. A handler node uses the implementation address with an unknown file
offset unless that function already has an independently located graph node;
the method-record offset does not locate the handler's code.

Incomplete reference kinds do not discard known typed calls or partial
provider call references. A `provider_call` with `observed` resolution retains
the provider-reported call site and endpoint without claiming generic direct,
indirect or Objective-C dispatch semantics. Its `call_reference` evidence
preserves the original endpoints, classification, raw provider type and
provenance, even when the target node is a containing procedure. Hopper's
`none`, `unknown`, `direct` and `objective_c` labels stay provider-scoped;
unknown numeric types remain available in the raw type field. Target-only
callee fallback uses `provider_call` with `inferred` resolution.

Callee fallback adds inferred targets while each retained route keeps its
original provider and call site. If enumeration fails, known routes remain alongside an unresolved
failure; cancellation still terminates the request. A node-limit omission keeps
the route's known relation while marking its target unresolved. Distinct call
sites to the same omitted target retain separate evidence.
Reports sharing a call site and containing target procedure retain all their
original endpoint evidence on the shared graph edge. Different reported
relations retain separate edges, independent of enumeration order.

Session discovery describes two automatic source routes for this trace:
`authored_ui_dispatch` needs Interface Builder decoding and dispatch metadata;
`native_seed_call_trace` needs native address resolution, dispatch metadata and
a call reader. Metadata can come from direct inspection or `list_names`;
the call reader can supply typed `procedure_references` or inferred
`procedure_callees`. An authored UI-to-handler edge remains useful without
call expansion, and native-seed tracing can proceed without UI decoding.
These routes add no request option or default mode, so discovery omits
`default_mode_available`. Availability describes source prerequisites;
the result reports the query's actual matches, coverage and failures.

`trace_native_values` / `rea trace-native-values <binary> <procedure> --provider
 ghidra` composes high-p-code def-use graphs across statically resolved calls.
Logical CALL arguments bind to recovered parameter ordinals; recovered RETURN
values bind to CALL outputs. These edges are decompiler-derived. Constants,
operators, LOAD/STORE and branch operands are included inline. Alias effects,
persistent state, RNG roles, missing/variadic bindings and ambiguous destinations
remain unknown. Budgets control depth, decompilations, call-site resolutions,
nodes and edges. Node payloads are bounded to 8 MiB and serialized results to
32 MiB. Pagination returns edges whose source is on the node page and preserves
stable IDs for endpoints outside that page.

After fully examining and retaining a callee's parameters, an unmatched
recovered CALL operand is reported at the caller's call-site address in
`unknowns[].call_inputs`. One group lists its `input_indices` (positive p-code
input positions; input 0 is the destination), `call_node_id`, exact resolved
`destination` selector and caller `evidence_id`. The operands themselves stay
in the retained call node and source Evidence. For example, a three-argument
call with only parameter ordinal 0 recovered retains the index-1 binding and
reports indices `[2, 3]` together. This does not establish a variadic signature
or invent formal parameters.

A depth, function, node or edge refusal, unavailable value flow, or truncated
callee recovery does not establish such an examined gap. Those conditions
keep their existing unknowns and traversal reasons. Call-input groups remain
available when paging omits their call node; follow `call_node_id` in subsequent
pages or the source Evidence. Older traces may omit `call_inputs`. Parameter
and return bindings use canonical procedure addresses established by analyzed
dossiers while preserving the provider's destination selector.

Procedure, node and edge `evidence_id` values identify the source function
observations used by the trace. In an MCP session, retrieve them from the
Evidence bundle for inspection or export. A replayed source keeps the original
observation's identity; the trace also reports that replay occurred. Older
cached value traces are not replayed under the revised workflow profile, while
their historical Evidence remains available.

The one-shot CLI accepts `--evidence_output <new-path>` to save the trace and
the transitive source Evidence closure named by its links. The destination is
never overwritten. `--detail summary` requires `--evidence_output`; the bundle
still retains the complete trace and source Evidence.

Within one value trace, each exact procedure selector is attempted at most once,
including failed analyses. A failed seed returns the provider's original typed
failure and corrective guidance; it cannot establish a trace or target identity.
Failures while expanding a validated seed remain unknown observations and do not
establish canonical function identity. A cancelled expansion read returns the
cancellation. An expansion read whose provider cannot confirm cleanup of
resources it owns stops the trace: the result is that provider's own
`cleanup_incomplete` failure with its resources and any bound cleanup retry, and the work
admitted before the stop is retained as partial Evidence with a located unknown
at the stopping read. A successful seed without a native def-use
model still returns its procedure and an explicit coverage unknown. An unrecorded
facet stays unknown; when the provider explicitly reports unavailability, the trace
retains its reason. A new trace can retry failed selectors.

Paging and traversal completeness are separate facts. `page_truncated` means the
page omits retained nodes, and the edges they source, before `offset` or after
`next_offset`. Every page repeats `traversal`: `complete`, or `truncated` with
`reasons` naming each observed cause: the `max_depth`, `max_functions`,
`max_call_sites`, `max_nodes` or `max_edges` budget, the fixed
`node_payload_bytes` allowance, `provider_pcode_truncated`,
`ambiguous_call_candidates`, or, only in a stopped trace's partial Evidence,
`cleanup_incomplete`. Each cause also has a located unknown. A budget is
reported only after it rejects work, so an exactly filled budget is not
truncation; a depth or candidate limit is reported only when no other path
analyzes or queues that destination. `total_nodes` and `total_edges` count
retained rows. `truncated` remains true for either kind of omission. Failed
analyses and unresolved calls stay in `unknowns` and do not truncate the
traversal. A provider-classified thunk whose target the trace did not reach
by any path adds an unknown that names the target in `related_procedure`; the
target is reported, not traversed. Each page reruns analysis; pages are not
pinned to one snapshot across session edits.

The raw Java `is_dead` flag can remain set after Ghidra decodes a live block;
`block_membership` reports actual syntax-tree membership separately.

The provider dossier itself retains up to 3,000 p-code operations, 64 inputs per
operation and 12,000 def-use edges, with explicit omitted counts. Memory effects
cover high-p-code `LOAD` and `STORE` operations; direct memory address varnodes
in other operations are excluded, so an empty effect list does not establish
that the function accesses no memory. `procedure_references` can supply
complementary recorded instruction references, with its own coverage limits. A
`STORE` may describe stack memory and does not itself prove persistent state.
The Ghidra analysis profile commits to this effect scope. Snapshots from before
that commitment are rejected; analyze without the snapshot and save a fresh one.
To keep historical Evidence, copy the old snapshot's `evidence_bundle` object to
a separate JSON file and import that bundle. Import validates the Evidence; it
does not replay the old provider analysis.

Jump-table evidence keeps numeric `mappings`, explicit `default_targets`, and
backing `data_sources` separate. A null case value denotes an unresolved
case, never a known default. Ghidra pairs typed case/default tokens with the
recovered block entry and its unique indirect dispatch predecessor; it does
not zip unequal label and destination arrays. Shared case bodies retain each
label. Negative numeric tokens are checked against their encoded magnitude;
nonliteral, ambiguous, or nonexact JSON integer labels remain unknown.
Unknown-label diagnostics retain the token text, encoded unsigned magnitude,
target and dispatch so callers can inspect the original observations.
Decompiler load-table metadata supplies observed entry sizes and counts
without assigning every backing table to each mapping. These observations
describe the decompiler's recovered switch, not guaranteed original source.
Legacy records without `default_targets` normalize to an empty array and
retain their existing unresolved mappings.

AArch64 jump-table recovery additionally verifies byte and halfword relative
forms from unsigned bounds, register definitions, table loads, branch bases,
scaled ADD/BR instructions and the recovered target set. It reads exactly the
proven count and preserves unknowns for other forms. Real ELF and host ARM64
Mach-O fixtures check each case against source-owned return values.

## Static inspection

Thin Mach-O admission and each admitted FAT slice walk declared load-command headers, checking
width-specific alignment, command sizes and exact `ncmds`/`sizeofcmds` agreement
before opening a provider. Headers beyond the initial probe use another
4096-byte window; admission skips command payloads. Native image readers use
the same framing owner and perform their own payload checks. This validation
does not add a global command-table byte cap.

Native target admission checks Mach-O slice headers before assigning FAT
identity. A shared `CAFEBABE` prefix whose declarations do not identify Mach-O
images receives the generic unsupported-format refusal, including JVM class
files larger than the bounded admission probe. This does not identify a partial
prefix as a validated JVM class. When the shared header fields form a plausible
JVM version, target admission and the Mach-O image reader check complete JVM
framing up to 16 MiB. A complete class remains
unsupported even if its constant pool resembles a known FAT CPU declaration.
Above that bound, a malformed FAT interpretation remains unresolved if the
prefix could still belong to a JVM class. A header that rules out a JVM class
allows the reader to report a recognized FAT range error directly.

`inspect_artifact` and `extract_artifact` retain universal Mach-O slices under
their CPU names from `rabin2 -Aj`, including 32-bit ARM implementations such as `armv7`,
`armv7s`, and `armv7k`. These names are reconciled with the FAT CPU subtype;
the structural reader's `arm` family label alone does not identify a slice.
Available CPU type, subtype/capability bits, byte range, and alignment remain
checked against the source bytes. Inventory records source ranges and hashes, and
extraction copies those ranges without running the target. This does not
expand any analysis provider's supported architectures.
Recent rabin2 builds report numeric CPU type and subtype, including the
capability bits. Older builds can omit them. R2REA records those omissions
and checks available ranges against the FAT table. Malformed JSON produces
a parse diagnostic.
The hidden Apple ARM64 compatibility row is retained separately from the
raw `nfat_arch` count and admitted only from its extra FAT table slot when its
in-range Mach-O header matches the row. `list_architectures` preserves the
per-row `hidden` marker from rabin2 output. Mach-O image and Electron fuse
inspection include the row in architecture selection while retaining that
marker in their reported slices.

The four app resource commands, `inspect_plist`, `inspect_asset_catalog`,
`inspect_keyed_archive`, and `decode_interface_builder`, use a separate read-only
resource session when the CLI input is a bundle directory. They do not require
`CFBundleExecutable`, resolve a program by filename convention, or establish
executable identity. For MCP, select the app with `open_bundle_resources` before
querying its resources. `inspect_plist` defaults to the selected bundle's
Info.plist. A declared executable is not opened or validated by this resource
route either.

Resource-only Evidence has a null `subject`; results identify the selected
root through `resource_root`, and executable target digests remain null. Use
the reported per-resource provenance for the bytes actually read. A supported
Info.plist layout identifies a resource root; it does not establish that the
plist contents or every resource can be decoded. Parsing, resource selection,
and filesystem failures remain explicit outcomes of their respective readers.

Executable analysis still uses `open_binary` and the ordinary binary admission
checks. Missing or invalid executable declarations, unsafe program names, and
unresolved program paths remain typed failures on that route. Resource sessions
do not support binary-only operations or binary analysis snapshots. See the
[resource session contract](../../reference/mcp-contracts.md#identity-and-discovery)
for session status and provenance semantics.

`inspect_plist.format` describes the selected source, not plutil's conversion
format. Sources explicitly identified as XML, binary or JSON retain those
labels. For any other `file` description, a bounded source-prefix probe
recognizes leading XML markup, including UTF-8 and BOM-marked UTF-16 sources.
`file` reports `data` for XML containing a control character or NUL byte, which
CoreFoundation can still read; the probe labels it `xml`. Unidentified text and
OpenStep plists, including a data-only value such as `<deadbeef>`, report
`unknown` even when plutil decodes their values through an XML conversion.

Plist inspection reads bounded original bytes through an owned file descriptor.
Binary and UTF-8/BOM-marked UTF-16 XML sources decode directly, retaining scalar
facts without a mandatory `plutil` conversion. UTF-8 JSON containers also decode
directly when their number facts need no further classification; explicitly
identified JSON sources can have scalar roots. Unidentified primitive text keeps
its existing conversion route, so OpenStep `123` remains a string. OpenStep,
unsupported XML encodings such as UTF-32 and declared legacy encodings, and JSON
numbers requiring XML type facts retain the `plutil` route. So does XML that
REA's XML reader rejects as not well-formed, which CoreFoundation can still
accept: a limitation names REA's reason, and a document `plutil` also rejects
stays refused with its diagnostic. Plist structure errors in well-formed XML
remain refusals without conversion. Invalid UTF-8 and
encoding-declaration mismatches remain explicit failures. Direct-source
provenance records `file` without claiming conversion; conversion limitations
and invocations appear only when conversion actually ran.
XML sources must also pass native format validation, with native refusals retaining
their diagnostics and successful validation recorded in provenance. Original
unknown scalar text, reasons and limitations survive successful validation;
output-budget omissions remain omissions.

Source input is limited to 64 MiB. Binary and direct XML decoding reserve an
estimated 64 MiB decode budget before parsing; this is not a hard process-memory
bound. The XML estimate charges every element and every text, comment or CDATA
node of the decoder's DOM at a measured upper bound, so a plist made of many
small elements reaches it at a few MiB of source. JSON decode memory has not
been measured and has no equivalent decode estimate. A refused input reports non-retryable `resource_constraint` with
`reported_limits.maximum_input_bytes` for the input ceiling or `reported_limits: { boundary: "plist-decode-bytes", maximum: 67108864 }` for the decode budget (with `details.refusal.unit: "bytes"`).
Ordinary direct-source decoding has a ceiling of 997 source nesting levels,
derived from the existing 1000-level JSON result capacity. Three levels are
reserved for typed scalar fields, the report value and its Evidence envelope.
Deeper input reports `resource_constraint` with
`reported_limits: { boundary: "plist-nesting-depth", maximum: 997 }` and `details.refusal` naming the fixed nesting allowance and its `unit` (`"levels"`).
XML admission also requires native validation, which
can refuse input below this decoding ceiling. Compatibility conversions can
likewise encounter an earlier native utility refusal; both retain native
diagnostics. Archive and Interface Builder decoding retain their separate
128-level allowance. Worker limits and host memory do not raise these fixed
allowances, and the unchanged request fails the same way.

A plist explicitly selected through the path input or as the active plist target
reports an unreadable or malformed selection as `invalid_request`. A missing or
unreadable default plist of another target reports `capability_unavailable`.
Permission failures remain `access_denied`; output and cleanup failures retain
their own error categories.

Selected plist paths preserve filesystem resolution, including `..` after a
directory symlink and trailing directory separators. Resource-only bundle
sessions resolve relative selections from the bundle root with the same path
semantics as executable sessions; the reported source path retains those
selected segments. `source_sha256` identifies the stable bytes used for
classification, decoding, and any native conversion. In an executable session the
Evidence subject names the plist that was read: its `source_path`,
`source_sha256`, and format `plist`, not the open program. A resource-only
session keeps a null subject.
For either bundle session, the selected plist must resolve inside the opened
bundle. Use `rea inspect-plist <path>` or open the plist itself in MCP when
it resides outside the bundle.

A conversion refusal includes plutil's diagnostic from either output stream.
`details.captured_output` retains bounded stdout/stderr excerpts, observed byte
totals and exit status. `truncated: true` means those excerpts are incomplete.

A dSYM companion that `dyld_info` refuses for an unbacked text section reports
`unsupported_target`, retaining the exact diagnostic and directing inspection
to the linked Mach-O. This classification requires both the recognized native
refusal and an independently parsed dSYM Mach header; other tool failures keep
their failure outcome.

Observed `dyld_info` diagnostics include `unknown mh.filetype 4` and
`unknown filetype 4` for `MH_CORE`, and the corresponding `3` spellings for
`MH_FVMLIB`. These refusals report `unsupported_target` when the independently
parsed Mach header confirms the reported file type. The error retains the exact
native diagnostic and recommends a linked Mach-O executable or relocatable
object. This classifies the selected target's refusal; it does not establish
support for core-dump analysis, historical FVMLIB layouts, or unobserved native
diagnostic spellings. Unknown or contradictory header values and signalled
commands remain failures.

`inspect_macho` reads load-command framing and fields from the selected Mach-O
bytes. It does not use line-delimited tool output to decide where a command,
section, or embedded string begins. Names whose bytes are not valid UTF-8 have
a null text value and retain their original bytes as lowercase hexadecimal in
`name_bytes_hex`, `segment_bytes_hex`, or `path_bytes_hex`; fixed-width names
stop at the first NUL, and command paths exclude their NUL terminator. Older
retained Evidence may omit the byte fields. Large binary sizes and offsets that
cannot be represented as safe JSON integers retain an exact hexadecimal field;
the corresponding numeric field is null. A section alignment too large to
represent in bytes retains `alignment_exponent` instead.

Unknown or partially decoded commands retain their selected-slice-relative
offset and size. Their unexamined fields are described in load-command coverage
limitations; an exhaustive command inventory does not by itself establish that
every payload field was decoded. `inspect_macho.selected_architecture` identifies the exact selected Mach-O slice
and its `container_file_offset` in the input file. A thin Mach-O has a known
offset of zero; an unknown universal-slice offset stays null. The Evidence
subject format describes the input container: `mach-o-universal` for FAT files,
including those with one slice. The normalized result also reports the container
in `format`; `selected_architecture` identifies the selected Mach-O image.
Architecture `file_offset` values are container-relative. Entrypoint, segment
and section `file_offset` values retain their source meaning and are relative
to the selected Mach-O slice. Decoded load-command fields retain their original
values. Repeated fields, such as each `LC_BUILD_VERSION` tool, are keyed
`name #n` in order. Each decoded `LC_LINKER_OPTION` string is keyed `string #n`
and checked against the declared `count`. Evidence locations map the LC_MAIN entrypoint and nonempty file-backed segment
ranges to container offsets by adding the observed slice offset. Zero-fill
segments do not produce file ranges. When the selected slice's container offset
is unknown, those mapped locations are omitted with an explicit limitation;
architecture inventory locations remain available.

If a load-command or FAT table allowance stops inspection, the refusal reports
the producer's budget name in `details.reported_limits.boundary` and its
effective maximum in `details.reported_limits.maximum`. For example,
`macho_load_command_projected_bytes` names the retained-output allowance and
`macho_fat_slice_records` names the selected-slice table allowance. The native
command timeout does not raise these budgets.

`inspect_macho.encryption` reports the `LC_ENCRYPTION_INFO(_64)` state of every
slice, not only the selected one. It decodes only the FAT table, slice headers
and load commands. A `0xcafebabe` input of at most 16 MiB with a plausible JVM
version is first read whole to resolve its identity. That read can include code
bytes. Other inputs read only the structures above. A slice is `encrypted`
when its single encryption command has a nonzero `cryptid`, `not-encrypted`
when `cryptid` is zero, and `absent` only when every
load command was read and none was an encryption command. A command whose width
or `cmdsize` contradicts the image, more than one such command, or a range past
the slice is `malformed`; a slice whose commands could not be fully read is
`malformed` or `unknown` with a reason, keeping any commands seen before the
failure. A slice with more than two encryption commands keeps the first two
and states the count in its reason. Range mapping in all slices shares one
budget of segment and section records (16,384, a sixteenth of the native
output budget); a slice past it keeps its status and reports its mapping as
`unknown` with that reason. Framing caps retained segment commands before decoding.
Only a successful mapping consumes the shared allowance; failed mappings leave
it available to later slices. Each slice's `range` is end-exclusive in slice and input-file
coordinates and maps to file-backed segment fragments, VM addresses and the
overlapping nonempty sections; bytes outside every segment remain unmapped
fragments. An unmapped file-only segment (`vmsize` and `initprot` both zero) keeps its file
bytes as fragments with null VM addresses. A segment whose file size exceeds its
VM size, whose VM range leaves the address space, or whose segment or section
file range extends past the slice makes the mapping `unknown` with a reason
while the slice keeps its encryption status. `architecture` is the CPU name of the record at the same offset,
size and CPU identity, and is null when no single record matches. A ciphertext
range adds a limitation naming its input-file bytes and its declared VM ranges,
because disassembly, decompilation, strings and references derived from them do
not describe program code. Encryption is read through the same regular-file
descriptor that `inspect_macho` binds for its load-command reads, whose SHA-256
must match the session target before and after the native tools run, or the
call reports `artifact_changed`. A target that cannot be opened, or a
symlinked, non-regular or changing target, fails the call instead of reporting
tool facts without an encryption status.

Ghidra, Hopper and radare2 results on a Mach-O target carry the same
limitation for the analyzed slice. VM ranges appear only for a fresh Ghidra
import of a thin file; other programs state input-file offsets only, with the
reason their addresses are not established, and when the engine chose a slice
from a universal file itself, which slice it loaded is stated as unknown.
Ready-only answers wait until the provider's encryption read has completed.

Hopper's `address_to_file_offset` combines the native image-relative mapping with
original-file coordinates only after checking the source against the session's
SHA-256. FAT tables and embedded Mach-O headers come from that same hashing pass.
A changed or nonregular source reports `artifact_changed`; an unreadable or
missing source reports its access or filesystem failure. Those errors retain the native offset,
loaded header and provider source path in `details.partial_observation`, with the
original-file coordinate explicitly unavailable. Restore the original bytes or
reopen the changed executable to obtain verified coordinates. Snapshot replay
remains historical evidence for its recorded artifact identity.

A selected Hopper database's digest identifies the database rather than its
original executable. Original-file mapping is unavailable for that selection;
native mapping facts remain in partial evidence, and `read_bytes` still reads
the loaded database. Open the original executable to verify source coordinates.

Native Xcode command execution uses shared process supervision with a 60-second
deadline and a 64 MiB aggregate stdout/stderr budget. Timeout, cancellation,
stream failure, and output exhaustion retain the captured output, exit details,
and cleanup outcome in the error result. Truncated output is never parsed as a
complete observation.

- `trace_dylib_resolution` / `rea trace-dylib-resolution <app-or-mach-o>`
  parses Mach-O load commands in TypeScript and follows dyld's path expansion
  for every executable in an app bundle, or for one Mach-O within its directory.
  It reports each `@rpath`, `@loader_path` and `@executable_path` candidate with
  its outcome. Paths outside the analyzed root, including shared-cache system
  libraries, stay undetermined. See
  [Apple application analysis](../apple/apple-application-analysis.md#dylib-load-resolution).
  ARM64 slice labels distinguish `arm64v8`, `arm64e`, and `arm64e.x1` while
  retaining raw CPU subtype and capability bits. The `arm64` and `arm64e`
  request filters select their respective families; a shared family label
  does not establish dependency compatibility across different subtypes.
  Executable-root discovery preserves traversal uncertainty, including
  undecodable filenames and skipped symlinks, as partial coverage. Known
  executable roots remain available; unexamined names and symlink targets
  cannot establish an empty root set or the absence of other roots.
  A dependency symlink whose target is not valid UTF-8 is undetermined, with
  its stored target bytes in the limitation and partial coverage; a selected
  root crossing such a symlink is refused with the same bytes in its diagnostic.
- `inspect_asset_catalog` / `rea inspect-asset-catalog <app>` reads compiled
  `Assets.car` metadata through macOS `assetutil --info`. Catalog digests, raw
  rendition fields, pagination and exact UI resource-name matches are returned.
  `inventory_coverage` describes traversal of source entries and remains
  `unknown` when the reader cannot represent a filename. Represented symlinks
  are inventoried but their targets remain uninspected, with a limitation.
  `catalog_coverage` and `resource_key_coverage` separately describe examined
  catalog metadata and the UI join; an unmatched key cannot establish absence
  when either source is incomplete. Resource wrappers retain their serialized
  class and authored runtime class, including AppKit `NSCustomResource` names.
  Invalid producer JSON and subprocess failures retain captured output with
  their typed failure reason and selected catalog path. A complete normal
  assetutil exit declaring that exact catalog path `is not a valid AssetCatalog`,
  or its observed `Undefined error: 0` / `invalid file` rejection, reports an
  invalid-artifact failure. Other tool failures retain their own
  classification; unrecognized diagnostics do not establish malformed bytes.
  Catalog-reader cleanup retains the primary
  integrity, utility or cancellation failure and its cleanup resources; the
  provider retains catalog, Interface Builder and keyed-archive readers until
  cleanup is confirmed. A catalog failure also retains cleanup failures from
  its parallel Interface Builder join. Image extraction and undocumented rendition
  interpretation are unsupported.
- `inspect_keyed_archive` / `rea inspect-keyed-archive <plist>` reads XML or
  binary Foundation keyed archives without instantiating classes. For an active
  app, provide its relative archive path as the second CLI argument or MCP
  `path`. Results retain original `$objects` indices, named `$top` roots,
  shared/cyclic references, class descriptors, raw serialized fields and
  malformed/unresolved/nil references. Missing fields stay absent; unknown
  classes are preserved. Select `root`, `offset` and `limit` explicitly.
  Named parser limits report the exhausted bound and its maximum in
  `details.reported_limits` on a `partial` error.
  Binary references retain their serialized type-8 UID identity; ordinary
  dictionaries with `UID` or `CF$UID` keys remain authored data. XML uses
  Foundation's single numeric `CF$UID` dictionary convention for references;
  a numeric `UID` dictionary remains authored data. Reference identity follows
  the parsed format, rather than the displayed key alone. Object `kind`
  describes the decoded archive value: data, dates and numbers
  remain `scalar` when their JSON value uses a `$plist_type` wrapper. An actual
  dictionary with the same fields remains `dictionary`.
  XML must be well-formed. Data literals use
  [CoreFoundation's raw ASCII quartet rules](https://github.com/swiftlang/swift-corelibs-foundation/blob/384ff680be7c7445fee6ce0c55e9ae11a46e07c5/Sources/CoreFoundation/CFPropertyList.c#L1588):
  non-alphabet ASCII characters are ignored and an incomplete final quartet
  emits no bytes. Character references retain their source spelling for data
  decoding. Non-ASCII content, child markup and self-closing `<data/>` are format
  failures; explicit `<data></data>` represents empty data.
  Each XML dictionary key must have a following value element; a final key
  without one is malformed. An explicit empty string remains a value.
  Binary UID payloads may use nonminimal byte widths. REA normalizes them only
  in a private decoder copy; archive digests still identify the original bytes.
  Positive binary-plist offset and object-reference table widths are read from
  the source; nonstandard widths are normalized only in that private copy for
  the pinned decoder. [Foundation's table checks](https://github.com/swiftlang/swift-corelibs-foundation/blob/swift-6.2.3-RELEASE/Sources/CoreFoundation/CFBinaryPList.c#L759-L789)
  accept positive widths subject to extent/reference bounds, and its
  [sized-integer reader](https://github.com/swiftlang/swift-corelibs-foundation/blob/swift-6.2.3-RELEASE/Sources/CoreFoundation/CFBinaryPList.c#L707-L730)
  handles non-power sizes. Widths over eight bytes follow its unsigned 64-bit
  accumulator semantics.
  UID values above JavaScript's exact integer range return an unsupported-target
  outcome instead of rounded reference identities.
  UID 0 cannot distinguish conditional nil from ordinary nil. Limits are
  64 MiB of input, 200,000 objects/references and 128 nesting levels.
  XML, OpenStep and binary dictionary entries retain their source keys,
  including `__proto__`, through archive projection and CLI/MCP results.
  XML key names combine their text and CDATA segments without trimming or
  expanding literal CDATA entities. The original archive digest is preserved.
  Symbol fallback accepts complete Objective-C class/metaclass symbol leaves,
  including qualified names. Pointer/string labels that merely contain a class
  marker do not establish classes. Provider namespace method labels are not
  interpreted as Objective-C declarations; class definition versus import origin
  remains unsupported coverage rather than an inferred classification.

- `decode_interface_builder` / `rea decode-interface-builder <app>` reads
  compiled storyboard and nib resources into objects, outlets, actions,
  connections and controller/class names. A full app graph is often several
  megabytes (XLD.app: 6.7 MB, about 2M tokens, which also exceeds the default
  MCP response budget), so MCP callers should pass `detail: "summary"`. The
  summary keeps every decoded document and node/edge/coverage counts and
  retains the complete Evidence; page rows with `inspect_analysis_view`
  `view: {kind: "interface-builder", collection: "nodes", document:
  "Contents/Resources/Base.lproj/MainMenu.nib", offset: 0, limit: 64}`.
  `document` selects rows whose evidence names that exact
  `documents[].relative_path` (nodes and edges only); `source_truncated` keeps
  graph incompleteness visible on every page. `verify:interface-builder` compiles
  a source-owned AppKit XIB with `ibtool`. Storyboards require an installed
  iOS platform; unsupported archive forms remain explicit.
  XML plist archives accept UTF-8 and BOM-marked UTF-16 in either byte order.
  Bundle executable resolution and Hopper's minimum-version check admit
  `Info.plist` only when its opened descriptor is a regular file of at most
  64 MiB. A symlink at the selected path can resolve to that regular file.
  The separate 16 MiB budget applies to the decoded representation.
  App bundle `Info.plist` executable resolution uses the same decoder as keyed
  archives and Interface Builder. The decoder consumes an initial
  BOM and rejects malformed byte sequences, unsupported encoding declarations,
  and declarations that disagree with the detected encoding. It never substitutes
  UTF-8 for a declared encoding it cannot process. Archive and evidence digests
  still identify the original serialized bytes. Bundle resolution reports
  malformed bytes and unsupported encodings against the original plist path
  before looking up the executable. Interface Builder decoding
  accepts recognized NSKeyedArchiver or ibtool document structures and native
  NIBArchive records; an ordinary plist renamed `.nib` remains undecoded with
  partial `archive_decode` coverage. An explicitly empty ibtool object document
  remains a recognized empty document. The decoder limits aggregate input
  archives to 32 MiB.
  Before decoding, it also bounds the serialized structure: expanded binary
  plist references, NIB table records, XML elements and text, plus their
  projected representations must fit the 256 MiB aggregate decode budget.
  NIB string values, data, property names and class names are charged at each
  projected JSON occurrence, including when the archive reuses one source
  value. Binary plist data projection also accounts for the temporary byte
  copy made by the pinned decoder projection. These are format-derived
  representation reservations, not exact heap measurements or a process-wide
  heap ceiling.
  Archives beyond either aggregate budget are omitted with their paths and an
  explicitly partial `archive_decode` facet; previously decoded documents and
  their identities remain available.
  The same facet is partial when source traversal cannot represent a filename
  or an archive-shaped symlink was skipped. Unknown filename coverage has no
  invented document count; known skipped nib and storyboard links are counted
  as omitted. A readable empty bundle can report complete zero-document
  coverage. Source I/O and identity failures retain their acquisition error
  instead of being labeled invalid archive content. Rejected plist decodes
  release their representation reservation for later documents.
  Repeated NIBArchive fields retain all serialized values in order. Array
  outlet connections resolve each serialized member and retain the collection
  object ID and member position on the outlet observation. NIB hierarchy uses
  recognized child fields, reverse `NSSuperview` links and window content links.
  AppKit registry pairs with a resolvable `NSRoot` owner establish top-level
  membership; other registry associations alone do not establish visual
  parentage and leave hierarchy coverage partial. Known non-view cell ownership
  and control-view backreferences remain raw facts. Conflicting explicit parents
  remain unknown rather than choosing an archive-order winner. Retained objects
  keep their decoded fields; uncertain registry diagnostics retain the source
  registry, child and value IDs. Missing, malformed or repeated registry
  declarations also qualify hierarchy coverage.
  `NSString` objects with the [recognized `NS.bytes` representation](https://github.com/swiftlang/swift-corelibs-foundation/blob/main/Sources/Foundation/NSString.swift#L201-L215) are decoded
  as UTF-8 without substituting malformed bytes. A failed conversion retains
  the source string object ID and `nibValues.NS.bytes` base64 data; dependent
  authored classes, titles and selectors remain unknown, and object, class,
  connection and archive-decode coverage is partial. Other decoded objects and
  connections remain available. Genuine U+FFFD and leading U+FEFF characters in
  valid UTF-8 retain their identity; opaque data fields are not interpreted as
  strings. This does not establish support for other NSString representations.
  Embedded `UINib` archive data remains retained and undecoded; affected
  object, connection, class and hierarchy coverage is partial. Recognized
  `UIStoryboardShowSegueTemplate` source records similarly qualify connection
  coverage until their navigation semantics are decoded.

- `inspect_native_dispatch_metadata` /
  `rea inspect-native-dispatch-metadata <app-or-binary>` prefers a validated macOS Mach-O byte reader. It decodes
  64-bit little-endian Objective-C class/metaclass records, superclass pointers,
  absolute/relative method entries, ivar offsets/sizes/alignment and protocol
  declarations. It also decodes Swift nominal type declarations, simple Swift
  conformances, static synchronous witness slots, signed-relative pointers and
  non-generic, non-resilient class vtable descriptors. Records include exact virtual addresses/file offsets and
  artifact evidence. Vtable indexes are metadata word offsets; witness indexes
  start after the conformance header. Names unavailable in metadata remain null.
  The selected Mach-O header must match the requested CPU family for both thin
  files and universal slices before metadata decoding. CPU subtypes and
  capability bits remain source facts; an `arm64` request may select an
  `arm64e` image under the existing slice preference policy.
  Objective-C class, protocol and category lists require eight-byte entries;
  Swift type and conformance sections require four-byte entries. Misaligned
  section lengths and unsupported non-PowerPC big-endian CPU declarations return
  `unsupported_target` with the selected path and precise reason. Recovery
  selects a well-formed or supported artifact and reopens that target.
  An unreadable adopted-protocol sublist leaves its class, category or
  `objc_protocol_records` entry available with partial decode status and
  `protocol_list_unreadable`. Independently decoded metadata and every
  readable protocol name remain available; an empty partial list does not
  establish that its owner adopts no protocols. Existing list and record
  limits remain in effect. Reader v3 uses a new analysis profile; snapshots
  bound to reader v2 are incompatible and must be regenerated for this recovery.
  The byte reader holds the whole selected file in memory, so it admits files up
  to 64 MiB / 67108864 bytes by default. Select a larger budget with
  `max_input_bytes` (CLI `--max-input-bytes`), at most 1 GiB / 1073741824
  bytes. The whole file counts, including every slice of a universal Mach-O.
  Results record `input_admission` with the effective budget, its source
  (`default` or `caller`) and the bytes retained. A refusal names the observed
  file size, the effective budget and its source, and either the budget to
  select or, above 1 GiB, a deep analysis provider.
  `swift_decls` lists each `__swift5_types` and `__swift5_types2` nominal type
  descriptor, which survives stripping: `kind` (`class`, `struct`, `enum`, or
  `actor` from the class actor flag), the descriptor's own `name`, `module`,
  `qualified_name` (`Outer.Inner`), `generic`, the metadata
  `accessor_address`, the descriptor `location`, and evidence citing its type
  record by section. Noncopyable types are recorded in `__swift5_types2`.
  Private and local types set `anonymous_context` because their anonymous
  context is omitted from `qualified_name`. When a parent context cannot be
  resolved, such as an extension of a type named only by a mangled name, a
  missing module, or a cyclic chain, `qualified_name` is null and the entry is
  partial with a reason. Access level, superclass, conformances, and fields are
  not reported by this facet. The `swift_declarations` coverage counters count
  examined type records and fully decoded declarations. Class vtable recovery
  reads the same descriptors, so an unreadable type record also keeps
  `swift_class_vtable_descriptors` partial.
  Nominal declarations, conformance type and protocol references, and class
  vtables share one snapshot-scoped name/context reader. Conformance `type_name`,
  `protocol_name`, and dispatch `owner` retain enclosing named types;
  conformances carry the known module.
  Unresolved parents preserve the leaf name and a partial identity reason,
  while independently readable witness implementations remain available.
  Protocol instance properties use the same property-list reader as classes.
  Unreadable instance properties and undecoded class-property lists keep
  the protocol's methods and record with partial protocol coverage; a
  `_classProperties` slot bound to another image counts as present, and an
  unreadable or unknown-fixup zero slot stays partial instead of absent.
  The `swift_class_vtable_descriptors` coverage counters count examined vtable
  slots and successfully decoded slots, rather than type-section entries.
  The `objc_class_method_ivar_metadata` counters count admitted class and
  metaclass objects and successfully decoded objects.
  A class whose `class_ro_t` sets `RO_HAS_SWIFT_INITIALIZER` gets its field
  layout from the Swift metadata initializer at load. In such a class, an ivar
  with a stored offset of 0 has a null `offset`. An ivar with a stored size of 0
  has a null `size`, `alignment` and `type_encoding`. Either row is partial with
  `ivar_layout_assigned_at_load`. A field of a zero-size type, such as `Void`,
  has the same stored bytes as a placeholder, and the ivar list does not record
  the field's type, so its size is reported as unknown too.
  Metadata strings are read to their NUL terminator within the image's file
  mappings. Strings shorter than 4,096 bytes have no further allowance.
  Longer strings share 4,096 characters per `max_records`: a record whose
  distinct long strings would pass that fails with the
  `metadata_string_characters` limit. The result may repeat as many characters
  of long strings, counted once for each row or coverage reason that copies a
  name or encoding. When it would repeat more, the image is decoded again
  without long strings, so each record that needs one fails with the same
  limit and the other records remain. A larger `max_records` raises the
  allowance.
  Pointers are decoded through the image's fixups:
  - `LC_DYLD_CHAINED_FIXUPS` rebases and binds, including the authenticated
    arm64e formats;
  - legacy `LC_DYLD_INFO` rebase and bind opcodes.

  Text relocation records retain their import identity without claiming a
  pointer value. Bind types are explicit: a non-lazy binding with no declared
  type is invalid. Reads that overlap only part of an encoded chained-fixup word remain
  unresolved rather than treating those stored bytes as an ordinary pointer.

  [dyld symbol names are byte strings](https://github.com/apple-oss-distributions/dyld/blob/dyld-1330/mach_o/BindOpcodes.cpp#L203-L208),
  compared with [`strcmp`](https://github.com/apple-oss-distributions/dyld/blob/dyld-1330/mach_o/BindOpcodes.cpp#L42-L56).
  Dependent library install names likewise originate as
  [load-command byte strings](https://github.com/apple-oss-distributions/dyld/blob/dyld-1330/mach_o/Header.cpp#L1278-L1298)
  and are [compared byte for byte](https://github.com/apple-oss-distributions/dyld/blob/dyld-1330/dyld/DyldAPIs.cpp#L607-L618).
  When a symbol or applicable library name has no lossless UTF-8 text
  projection, the affected binding remains unresolved and pointer-fixup
  coverage is partial; later readable bindings and other metadata survive.
  The internal fixup reader retains the exact name bytes and parsed binding
  fields, while public Objective-C and Swift results retain the unresolved
  reason instead of publishing a guessed symbol, library or class name. A literal
  U+FFFD or leading BOM in valid UTF-8 remains part of the name. Legacy
  weak-bind lookup has no library-name scope, so an opaque dependency name
  does not prevent decoding an otherwise readable weak binding.

  A Swift conformance whose type or protocol reference is an external bind
  keeps its name as `null` and carries the raw dyld identity in
  `type_binding` or `protocol_binding`; that record and its facet coverage are
  partial. Consumers of this output must handle nullable conformance names
  and use the typed binding fields instead of substituting a symbol as a
  display name. Indirect relative-pointer records also retain their binding
  identity. A decoded rebase to virtual address zero remains an address; only
  an unfixed zero in a nullable ABI field is treated as null. Incomplete or
  conflicting fixup streams keep affected pointers unresolved; coverage reports
  parsing and resource limits while retaining validated prefix facts.
  Conformance records preserve the raw three-bit `type_reference_kind`. Kinds
  0 and 1 identify direct and indirect nominal descriptors; kind 2 preserves
  the inline Objective-C class name and its source location. Kind 3 preserves
  an imported class binding or the local class-object address when available,
  but class metadata/name recovery requiring the Objective-C runtime remains
  partial. Unknown kinds retain the raw kind and reference location without
  being treated as absent or assigned a guessed type name.

  So an external superclass resolves from its `_OBJC_CLASS_$_` bind (for
  example `NSObject`). The `pointer_fixups` coverage facet names the mechanism.
  Class properties preserve each encoded attribute as a raw `{name, value}`
  pair, including commas inside C++ template arguments in the `T` type, for
  example `{ name: "N", value: "" }`, and report atomicity on the
  property: `N` means `nonatomic`; a complete typed attribute string without
  `N` means the Objective-C default `atomic`;
  missing or incomplete attribute metadata leaves `atomicity` and any
  unestablished read-only value null. A type attribute whose quoted class name
  never closes is incomplete and marks `objc_properties_categories` partial
  with `property_attributes_incomplete`. A property record that cannot be
  decoded, such as one with an empty or unmapped name, is reported as
  `property_decode_failed` at its entry address while sibling properties are
  retained. `is_meta_class`, `is_root_class`, and
  `ivar_count` are also nullable when the selected provider exposes only symbol
  names. Class implementation methods have null `is_required` and `is_optional`
  fields because those facts apply to protocol declarations; decoded protocol
  method lists retain their observed required/optional values. Class properties
  and categories are also decoded, from `__objc_catlist` and from
  `__objc_catlist2`, where Swift lists categories on classes it reaches through
  a Swift class stub. Categories record the
  extended class, local or external, plus
  their methods, protocols and properties; category methods appear as
  implementations with a `category`. A category whose class reference is null,
  is bound to a symbol other than `_OBJC_CLASS_$_`, such as the `_$s…CN`
  metadata symbol of another module's Swift class, or is a Swift class stub,
  keeps a null class, and `objc_properties_categories` coverage names that
  reference. A category's
  class property list (`@property (class)`), present when the image info
  declares it, is not decoded: the category is partial with
  `category_class_properties_not_decoded` and coverage names the list field.
  A field bound to another image's symbol counts as a present list. When that
  field or the image info cannot be read, the image info is too short to hold
  its flags, or the field is zero while its pointer fixups are unknown, the
  category keeps its decoded facts and is partial with
  `category_class_properties_unreadable`.
  Swift
  field-offset globals that are only
  initialized at runtime stay unresolved. Generic, resilient, async and
  coroutine tables, and inherited overrides, have explicit unsupported or
  partial coverage. Other providers retain the
  existing symbol-based inventory with its narrower coverage.
  Symbols without a reported location remain in that inventory: Swift symbol
  `address` and Objective-C `implementation_address` are null. An empty provider
  address is retained as `reported_address` in the symbol's evidence, whose
  location also remains unknown. Nonempty provider address syntax is preserved.

  Session discovery reports this workflow available when the bound provider
  offers direct metadata inspection or a `list_names` symbol inventory. The
  workflow tries direct metadata first and uses the symbol fallback only when
  that operation is unavailable; runtime failures remain failures rather than
  being replaced by symbol-only results. If the symbol fallback then fails or
  returns an invalid inventory, the error also keeps the direct operation's
  refusal under `details.diagnostics.binary_metadata_failure`.

`get_objc_classes` keeps names from the provider inventory. It coalesces rows
only when their exact selected-image pointer slots decode to the same class
import, including its binding stream, library ordinal, resolved library, weak status, and addend. Weak streams use
the implicit weak-lookup ordinal `-3` until an opcode supplies another ordinal. A literal filter is
applied to the original names before that join; if the filter selects only an
alias, the output keeps that exact row. `identity_coverage` distinguishes a
complete selected-inventory scan from partial, unsupported, and unknown cases.
Recognized Mach-O formats outside the native metadata reader's support retain
the provider's class labels with unknown import identity; malformed headers and
read failures remain errors.
The join also requires matching whole-artifact digests and matching provider-
owned selected-image facts: container, byte range, full raw CPU type/subtype,
and FAT table digest when present. A missing or overridden loader selection
remains unknown; the result describes agreement on the selected artifact image,
not an atomic observation of a running process or whole-program class coverage.

## Native desktop observation

`observe_native_ui` captures one explicitly selected existing PID/window ID on
macOS (Mach-O targets) and Windows (PE targets).

- On **macOS 14+**, screenshots use a selected-window ScreenCaptureKit filter
  and accessibility reads use macOS Accessibility (`AXUIElement`) within that
  window. Missing Screen Recording/Accessibility permissions produce actionable
  errors without broad capture or automatic permission prompts. AX selection
  requires one unique geometry match; ambiguity fails closed.
- On **Windows x64**, each capture runs inside a Job-Object-owned worker process
  loading the bundled native addon (`rea-windows-x64.node`). UI Automation
  (`IUIAutomation` / `IUIAutomation2` with bounded connection and transaction
  timeouts on a dedicated MTA thread) binds directly to the selected top-level
  `HWND`, and selected-window screenshots use a pre-flight responsiveness check
  (`IsHungAppWindow` and `SendMessageTimeoutW(WM_NULL)`) plus `PrintWindow` and
  WIC PNG encoding. Because the worker runs inside an owned Job Object,
  cancellation and `native_ui_deadline_ms` terminate even a hung capture without
  abandoning host resources. Nodes include optional Windows metadata
  (`automation_id`, `class_name`, Win32 `control_id`, `is_enabled`, and
  `bounds`), and the window header includes its Win32 `class_name`. Minimized or
  unpainted off-screen windows report a capture gap instead of returning a blank
  image. Target identity pins the caller-selected executable read-only
  (`FILE_SHARE_READ`), verifies the running process's live mapped image section
  (`ProcessImageInformation` and `MemoryMappedFilenameInformation`) matches that
  pinned file, cross-checks PE section metadata, and verifies the SHA-256
  digest. Access denial on elevated or protected processes fails closed without
  attempting elevation.

On both platforms, executable file identity/bytes and process launch time guard
against a different target or PID reuse.

Accessibility node values preserve strings, finite numbers and booleans as their
original JSON scalar types. Values that JSON cannot represent faithfully,
including unsafe integers, negative zero and non-finite numbers, remain null
with a path-specific gap and incomplete capture coverage. Null alone does not
establish that an accessibility value was successfully read or absent.
Failed role, title, value or action reads add a path-specific gap and mark the
capture truncated. An empty `actions` array with an action-read gap means the
available actions are unknown.

An initial PID or window mismatch is `invalid_request` on `pid` or
`window_id` and leaves provider availability intact. A selected window that
exists off screen is not a mismatch: selection succeeds and the permission and
capture checks report their own outcome. An unavailable executable
URL or unresolved executable path leaves identity unknown and reports
`capability_unavailable`. Identity or window loss
after the initial capture remains an observation failure with collected facts.
Permission and other helper failures retain their specific remediation text.

`capture_native_ui_scenario` takes child-index paths for click, increment/
decrement scrolling and text-value entry, or bounded waits. On macOS, actions
use `AXPress`, `AXIncrement`/`AXDecrement`, and `AXValue`; on Windows, actions
use UI Automation patterns (`Invoke`/`Toggle`/`SelectionItem`/`ExpandCollapse`,
`Scroll`/`RangeValue`, and `Value.SetValue`). No global event
injection is used on either platform. Unsupported actions fail explicitly. The result preserves
ordered before/after captures and gaps; an action may have occurred before a
post-action capture fails. Application state is left as-is; REA does not attempt
to restore it. Failed or cancelled scenarios return a typed error with the
collected report in `partial_observation`, including ordered step outcomes.
Cancellation preserves the caller's reason and remains observable through helper
cleanup. A later abort does not replace an earlier helper or output failure.
Cleanup failures retain their runtime owner until a confirmed cleanup retry.

Scenarios accept caller-selected action lists and accessibility node counts.
One wait step stays capped at 180000 ms. That cap has no runtime override.
The operation deadline is `native_ui_deadline_ms` (omitted means 180000 ms)
and does not raise the wait-step cap. The complete scenario result has a
64 MiB output budget. Screenshots are scaled to
at most 2,048 pixels and captured only for the selected window. On macOS, REA
compiles one owned helper per scenario, removes its temporary compiler cache
and stops its helper on cancellation; on Windows, REA runs each capture inside
a Job-Object-owned worker process so cancellation and `native_ui_deadline_ms`
terminate even a hung capture without abandoning host resources. REA does not
launch or own the selected application. UI actions may change application data
or trigger network activity.

## Windows read-only process sampling

`sample_windows_process` / `rea sample-windows-process <pe-executable> --pid <pid>`
samples one explicitly selected already-running Windows process read-only
against the active PE executable target. REA starts no target process, injects
no DLL or code, and requests no elevation. Each sampling call runs its native
probes inside a reusable Job-Object-owned worker process so caller cancellation
terminates even a stalled backing-file read without abandoning host resources.

Before sampling begins, the bundled Windows x64 native addon
(`rea-windows-x64.node`, `processSample` capability) pins the active PE target
with `FILE_SHARE_READ`, confirms the selected PID's live `MEM_IMAGE` backing
section (`ProcessImageInformation`, `MemoryBasicInformation`,
`MemoryMappedFilenameInformation`, volume/file ID, PE header metadata, and
SHA-256), and records the process creation time (`launch_time`). Subsequent
intervals re-verify PID liveness, creation time, and mapped backing path.
Elevated or protected PIDs fail closed with `process-access-denied`. If only
`PROCESS_VM_READ` is denied while `PROCESS_QUERY_INFORMATION` succeeds, module
enumeration is reported as unavailable with an explicit gap while memory, CPU,
thread, handle, and GUI counters remain collected.

Measured counters and summaries:

- **Memory** (`GetProcessMemoryInfo`): private usage, working set, OS lifetime
  peak working set, pagefile usage, and page faults, plus interval deltas and
  `private_receded_from_peak_bytes` / `working_set_receded_from_peak_bytes` to
  distinguish transient buffer growth from retained allocations.
- **CPU and threads** (`GetProcessTimes`, `CreateToolhelp32Snapshot`,
  `GetThreadTimes`, `GetThreadDescription`): process kernel/user CPU deltas,
  per-thread CPU deltas keyed by `(tid, creation_time)` so TID reuse is never
  conflated, thread names when set, and `threads_receded_from_peak` to separate
  thread-pool settle behavior from leaks.
- **Handles and GUI objects** (`GetProcessHandleCount`, `GetGuiResources`):
  kernel handles, GDI object counts, and USER object counts with interval
  deltas.
- **Loaded modules** (`EnumProcessModulesEx`, `GetModuleFileNameExW`,
  `GetModuleInformation`): start and end module inventories classified into
  `system` (under `%SystemRoot%`), `target-directory`, and `third-party`
  (shell extensions, hooks, or injected DLLs), plus `loaded_during_sampling`
  and `unloaded_during_sampling` deltas.

Caller controls bound every dimension: `duration_ms` (`0` for a single
snapshot, up to 180000 ms, default 2000), `interval_ms` (50..60000, default
250), `max_samples` (1..1000, default 100), `max_threads` (1..4096, default
256), `max_modules` (1..4096, default 512), `include_threads`, and
`include_modules`, alongside the fixed 64 MiB output budget. Cancelling
mid-window returns `AnalysisCancelledError` with all already-collected samples
in `partial_observation`; if the target exits mid-window, collected samples are
returned cleanly with `exited_during_sampling: true` and `coverage: "partial"`.

## Provider and verification boundaries

R2REA uses radare2 for native analysis. Record the version and any optional
plugin used. Distinguish metadata read from the file from inferred call
targets and recovered source. An unavailable plugin or missing debug file
leaves the relevant result unknown.

## Interface Builder hierarchy coverage

Bundle archive selection preserves directory traversal uncertainty, including
filenames that cannot be decoded as UTF-8. These names are not guessed or
counted as known archive omissions. Recognized symlinked `.nib` entries are
not followed; they retain their paths and reader limitations as counted archive
omissions. Either gap makes `archive_decode` partial and the graph truncated
while preserving decoded documents. Its `examined` count remains actual decode
attempts. `archive_object_decode` separately reports whether archive selection
and decoding examined the object sources; hierarchy-only and connection-only
unknowns do not make that facet partial. Asset-catalog resource-key joins use
this source coverage together with document and object projection coverage.
Incomplete hierarchy or synthetic hierarchy-node limits alone do not qualify
otherwise complete resource-key joins; omitted archives or resource objects do.
Archive omission reasons are counted independently of the bounded path samples.
A UID outside the exact supported range reports `unsupported_uid_exact_range`,
not budget exhaustion. Mixed source failures report `multiple_archive_decode_causes`;
limitations retain omission counts by cause even when individual paths exceed
the reporting allowance.

UI dispatch joins use the authored receiver's class independently of its
presentation kind (controller, view, control or another object). An unresolved
action receiver remains an examined, unresolved dispatch relationship and makes
`ui_to_objc_dispatch` partial. Graph object limits retain their own cause in
connection coverage, rather than being attributed to a connection budget.

A document's `hierarchy_complete` flag follows its own hierarchy coverage.
If graph limits omit a hierarchy source or destination, or prevent a hierarchy
edge or traversal from being retained, that document reports partial hierarchy
coverage. Retained unresolved edges remain in the graph and do not add to the
omitted-edge count. Coverage is evaluated separately for each document.

A keyed-archive hierarchy UID without an object-table entry marks the hierarchy
as partial while preserving decoded objects and known links. UID 0 remains
archived nil and does not count as a missing reference. Archive and evidence
digests identify the original serialized bytes.

## Keyed archive integer precision

The archive reader observes XML number element types and binary number markers.
XML values and their number facts are interpreted together from the validated
DOM and its original scalar source spans. Hexadecimal `<integer>` text, including
an optional sign, retains its value;
`<real>` text and CDATA segments are combined without inferring text from nested
elements. Real character references expand outside CDATA; integer and date
literals use raw source text.
Integers beyond the exact range of a JSON number are reported with the original
decimal text as `{ "$plist_type": "integer", "decimal": "<exact digits>" }` when
that source value can be associated unambiguously. Integral real values remain
numbers. Colliding integer/real values, unclassified numbers, and malformed UID
markers remain decoded with an explicit precision limitation. The limitation
also counts observed unsafe integer literals, including observations outside the
selected object page. Incomplete supplemental metadata produces an explicit
precision note without rejecting an archive accepted by the byte decoder.
Malformed XML scalar content becomes an explicit unknown rather than a prefix
number, guessed timestamp, or tag-only boolean. These unknowns do not disable
exact association for unrelated observed numbers. Nonnumeric
`UID` and `CF$UID` dictionary values remain ordinary data and are projected
recursively; numeric reference markers retain their original representation.

Value projection preserves serialized node kinds, IDs, references and pagination.
Exact and ambiguous value counts describe emitted root/object value instances;
a root and an object may contain the same value. Archive digests identify the
original bytes.

Interface Builder's XML and binary plist archives use the same number metadata
and exact-decimal representation for emitted node attributes. Projection follows
object and connection classification, so archive IDs, UID links and graph counts
keep their meaning. Precision limitations name the source document. Unsafe
integer-literal counts cover the archive, including fields not emitted as node
attributes; exact and ambiguous projection counts cover emitted attribute values.
Integral reals stay numbers, and ambiguous or incompletely observed values retain
explicit precision limitations. Before plist decoding, the existing aggregate
decode budget reserves estimated room for number metadata and attribute
projection; these estimates are not a hard process-memory bound. Keyed-archive
object identities always come from their original `$objects` table indices.
Authored `objectID`, `object-id`, `archiveUID` and `id` fields remain ordinary
object data and do not change inventory, reference, connector or hierarchy
identity: `interface_builder_object_id` and linked node IDs use the decimal
table UID, and the authored values remain in attributes. For example, an
authored `objectID: "2"` on table entry 1 identifies object `"1"`; its graph
node ends in `object:["1"]`. Nonkeyed ibtool dictionary IDs and native
NIBArchive IDs keep their source-specific meaning.
Connector endpoints require encoded UID references to archived objects; strings
and dictionaries that merely resemble resolved reference stubs do not establish
identity. Inline hierarchy dictionaries have no table identity and count as
omitted references, while independently referenced children remain available.
The UID identity rule follows the
[Foundation unarchiver's table lookup](https://github.com/swiftlang/swift-corelibs-foundation/blob/28249ced079d8e7ec03b821c039bf9868738c3fc/Sources/Foundation/NSKeyedUnarchiver.swift#L213-L223).
UIKit keyed nibs select their explicitly named
`UINibTopLevelObjectsKey` collection; generic `root` is used when that named key
is absent. Unsupported or dangling named roots remain incomplete rather than
falling back to another collection. The key spelling follows the independent
[WinObjC UINib reader](https://github.com/microsoft/WinObjC/blob/94f6b5bfdc09d945e30607b56124b6f94a5b9d7b/Frameworks/UIKit/UINib.mm#L104-L109).

NIBArchive float32 and float64 values retain non-finite values and negative zero
through projection as the same typed real wrappers used for plist values; per-document limitations
count those values. NIBArchive nil remains JSON null.

Dates are reported as `{ "$plist_type": "date", "iso8601": "<timestamp>" }`.
XML dates require a complete UTC spelling with fixed two-digit month, day and
time fields; short, negative and extended years are interpreted as UTC year
fields within JavaScript's date range. Unsupported calendar fields (including
leap seconds) and out-of-range dates remain explicit unknowns. REA does not
emulate CoreFoundation's normalization of overflowing calendar fields. Invalid
dates returned by other decoders retain `{ "$plist_type": "date", "iso8601": null }`
with a counted limitation. `inspect_plist` and Interface Builder decoding use
the same projection. Binary plist decoding refuses a reachable date whose marker
is not `0x33`; date and numeric payloads must end before the offset table.
Valid overlapping object records retain their independent source values. A valid `0x33` date is
reported with an ISO-8601 timestamp only when its float64 seconds are exactly
the canonical encoding of that millisecond instant. Any other finite binary
date uses `{ "$plist_type": "date", "iso8601": null }` and the counted
limitation; the archive bytes remain the source of the instant.

A negative-zero real is reported as `{ "$plist_type": "real", "value": "-0" }`
because a JSON number cannot carry the sign of zero. `inspect_plist` and
`inspect_keyed_archive` count these values in a limitation, and Interface
Builder node attributes use the same value. Positive zero and integer zero,
including an `<integer>-0</integer>` literal, remain the number `0`.

A dictionary that declares a key more than once keeps one value in the JSON
result, the last one. When `inspect_plist` decodes binary, XML or OpenStep
source directly, it reads each dictionary's keys before they collapse and adds
a limitation with the count of affected dictionaries and replaced values and the
first repeated key names. `inspect_keyed_archive`, Interface Builder analysis
(per archive path) and the `codesign` entitlements in `inspect_signature` add the
same limitation. Other plist readers may keep a different value. Opening an
app bundle refuses an `Info.plist` that may declare `CFBundleExecutable` more
than once, because which declaration names the program is ambiguous. JSON
sources and plists decoded through a `plutil` conversion are not checked:
those parsers keep one value per key before REA sees the result.

Known non-finite reals are reported as
`{ "$plist_type": "real", "value": "nan" | "+infinity" | "-infinity" }`.
These are canonical numeric labels, not a claim about original source spelling.
Binary IEEE reals retain NaN versus signed infinity; NaN payload bits and sign
are not represented in the JSON value, and the original bytes remain the source
for those details. XML CFPropertyList literals (`nan`, `+infinity`, `-infinity`,
`infinity`, `inf`, `+inf`, `-inf`, case-insensitively) decode to the same known
values. Case and aliases normalize; original archive bytes retain source text.

XML scalars whose identity cannot be established use
`{ "$plist_type": "unknown", "element": "integer" | "real" | "date" | "true" | "false", "literal": "<original content>", "reason": "invalid-literal" | "unsupported-markup" | "unrepresentable" }`.
A counted limitation accompanies these wrappers. Literal content retains its
original entity spelling, markup and line endings. Whole XML documents must
still pass strict well-formedness checks. Empty integer, real and date elements
are unknown scalars; boolean elements must be empty. Complete decimal/exponent
reals and signed decimal/hexadecimal integers accept their respective native
leading whitespace but reject trailing text. Arbitrary-precision integers
remain an intentional REA extension beyond CoreFoundation's integer range.
Finite real spellings that overflow the numeric representation remain unknown,
rather than becoming observed infinities. Known non-finite and unresolved scalar
values have separate counts. This replaces the former prefix-number and
incomplete-metadata fallback for malformed XML numeric content. Native
`inspect_plist` uses the same projection for plutil's XML conversion.

## Locate a byte signature

Use `search_bytes` after opening a target with Ghidra to locate a known constant
or instruction sequence. For example, `{"pattern":"48 8B ?? ?? 89","limit":100}`
returns ordered addresses with segments, source file offsets and containing
procedures. The CLI equivalent is
`rea search-bytes ./program '48 8B ?? ?? 89' --provider ghidra`.
Use `start`/`end` to constrain the inclusive address window, and continue with
`next_cursor` until `complete` is true. A cursor from another target, analysis
profile or project, pattern, mask, bounds, or document is rejected without
schema-repair guidance; the error does not claim which of those differs.
Inspect `searched` for page coverage and skipped uninitialized blocks. A
missing match does not establish absence from uninitialized or excluded memory.
This query never executes or modifies target bytes.

## Find code that uses a constant

Use `search_instructions` when you know a value or an instruction idiom but not
where the code uses it: an error code, ioctl number, port, table size or magic
such as `0x5a827999`, or `cpuid`, `rdtsc`, `svc #0x80` or an `mrs` of
`TPIDR_EL0`. For example, `{"scalar":"0x5a827999"}` returns each instruction
whose decoded immediate equals that value, with its address, containing
function, mnemonic, operands and bytes. Combine criteria to narrow it:
`{"mnemonic":"^svc$","mode":"regex","operand":"0x80"}`. The CLI equivalent is
`rea search-instructions ./program --scalar 0x5a827999 --provider ghidra`.

Select `procedure` to search one function, or `start`/`end` for an inclusive
window. Continue with `next_cursor` until `complete` is true; `truncated: true`
means the instruction budget stopped the page. Only disassembled instructions
are searched, and a constant split across instructions is not reconstructed, so
a missing match is not proof of absence. Follow up a match with
`inspect_native_instruction` or `analyze_function` at the returned address.
This query never executes or modifies the
target.

### Name and import selectors

`find_xrefs_to_name`, `xrefs`, `procedure_callers` and incoming
`procedure_references` resolve one name the same way on every provider. An
exact observed name wins. Otherwise a provider-reported import matches by its
imported name or library-qualified name, so `VirtualAlloc` and
`kernel32.dll::VirtualAlloc` both select Ghidra's `KERNEL32.DLL::VirtualAlloc`
(the library compares without case). `find_xrefs_to_name` then tries the
provider's procedure lookup and reports the provider's spelling as
`resolved_name`. Hopper reports imported names without their library, so a
library-qualified name stays unresolved there and lists the bare-name rows as
`candidates`; REA does not select one.

`procedure_callers` and incoming `procedure_references` also answer a symbol or
address outside every procedure, such as an imported name, an import
address-table slot or a data label. The result lists the provider's recorded
references to that address, each with its containing procedure, and identifies
the target without a body. Providers may disagree about which reference sites
belong to a function: on one MSVC x64 DLL, Ghidra and Hopper reported the same
18 references to `VirtualAlloc`, and Hopper placed one more of them inside a
procedure.

Name lookup reports distinct candidate addresses as an input ambiguity;
inventory order cannot select one silently. Duplicate rows at one address remain
a singular match, and a missing name remains an unresolved observation.

On `find_xrefs_to_name`, `limit` and the zero-based `offset` slice the
addresses in provider order after reference lookup. Omitting both returns
the available provider list. A page reports `observed_xrefs` before slicing
and `total_xrefs` only when the provider confirms it did not cap the read.
`provider_truncated` is null when the provider did not report a cap status.
`truncated` is true when the page or provider omitted rows, false when the
provider confirms an uncapped read and the page includes every row, and null
when completeness remains unknown. Advancing the offset can retrieve other
observed rows, within the available provider list.

Hopper procedure names must identify a procedure entry. A non-entry symbol returns
an input diagnostic with its coordinate and containing procedure; an explicit
numeric address still selects its containing procedure. Use
`resolve_containing_procedure` to request containment directly. IDA and Hopper
reject reserved `file-offset:` selectors before name lookup; source-file offset
selection belongs to the Ghidra import mapping.

Native function names carry observed symbol metadata where available. Ghidra uses
its function symbol's source and dynamic flags; Hopper and IDA leave origin
unknown because this adapter has no verified origin API. Comparison and matching
cannot use unknown labels as cross-artifact identity, even when their spelling
looks meaningful. Original labels remain in Evidence. This qualification does not
change address equality in a known common native coordinate context.
