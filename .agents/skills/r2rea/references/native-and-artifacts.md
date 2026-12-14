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

## Raw images

Establish the decoder and base address from caller inputs
or independent evidence. Check `omj` before translating a file offset.
For a loaded native image, use `inspect_native_load_image` to see the
file-backed maps. A file offset and an address can refer to different bytes.
