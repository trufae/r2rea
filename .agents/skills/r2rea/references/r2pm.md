# Optional radare2 plugins

Check the running engine through `r2rea doctor --provider radare2 --json`.
The local package index (`r2pm -s`), installed packages (`r2pm -l`) and
registrations in the running engine can differ. Use `r2pm -d PACKAGE` for
a package description. Ask before changing installed software.

- For other bytecode formats, look for a matching loader. Examples include
  `qjs` for QuickJS and `r2-lua53` for Lua 5.3. Confirm the file with `iIj`.
- For a model file, check for the `gguf` loader. For SquashFS, distinguish
  the built-in `squashfs` driver from the optional `squash` driver.
- For DEX information, check whether r2garlic supplies `pd:Gi`.
  For a second native pseudocode view, check which commands `LDj` reports.
  Record the selected plugin and any missing dependencies with the result.
- An installed I/O plugin such as r2frida does not authorize or establish a
  session. The file analysis workflow uses local paths only.

For platform formats and r2hexpat patterns, read
[Files and plugins](native-and-artifacts.md).
