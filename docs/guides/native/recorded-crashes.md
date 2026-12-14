# Saved ELF cores

Use these commands on a saved file. R2REA reads it locally without
starting the program or attaching to a process. A core can contain private
data. Keep the file and any exported results local.

```sh
r2rea inspect-with-radare2 ./core file_headers
r2rea inspect-with-radare2 ./core segments
r2rea inspect-with-radare2 ./core section_headers
r2rea inspect-with-radare2 ./core maps
r2rea inspect-elf-notes ./core
```

| Question                                  | View                            | What to check                                               |
| ----------------------------------------- | ------------------------------- | ----------------------------------------------------------- |
| What kind of file is this?                | `file_headers`, `header_fields` | ELF class, architecture, endianness and file type           |
| Which ranges were saved?                  | `segments`                      | Compare the file size and memory size of each load segment  |
| Where are the thread records?             | `section_headers`               | Look for register section ranges on supported architectures |
| How did radare2 map the image?            | `maps`                          | Compare loader mappings with recorded ranges                |
| Which signal or file names were recorded? | `inspect_elf_notes`             | Read the available signal fields and NT_FILE metadata       |

For MCP use `inspect_with_radare2` with an absolute `path` and the selected
`operation`. The built-in `inspect_elf_notes` reader takes the absolute
`path` directly. Keep each result with its file identity.

A loader can fill gaps with zeroes. A recorded file name can point to
a file that has since changed. A signal note alone does not establish
which thread received it or why the process stopped. Missing records
leave those questions open.

Radare2 builds with the [signal note fix](../../../R2FOLLOWUPS.md#saved-elf-images-and-cores)
also list `.note.siginfo` when the descriptor has enough bytes for its
common fields. Older builds can omit the section. Check the ELF notes
directly if it is missing.
