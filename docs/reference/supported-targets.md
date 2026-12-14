# Supported targets and requirements

R2REA needs Node.js 22.15 or later. Install radare2 separately for native
analysis. Run `r2rea doctor --provider radare2` to check the selected
executable and which optional plugins it can see. You can ask your agent
to run that check for you.

| Target                             | Where to start                                                                                                                  | Requirements                                                                                                     |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| ELF, PE and thin Mach-O            | [Native analysis](../../README.md#native-analysis) for functions, pseudocode, strings and references                            | radare2                                                                                                          |
| File headers and layout            | [Offline binary diagnostics](../guides/native/binary-diagnostics.md) for segments, sections, symbols and relocations            | radare2                                                                                                          |
| Embedded files and firmware        | [File regions](../../README.md#find-embedded-files-and-firmware-regions) for candidate headers at byte offsets                  | radare2 and its magic database                                                                                   |
| UBIFS, tar and ISO9660             | [List directories and read member bytes](../../README.md#look-inside-a-filesystem-or-compressed-stream) at a known image offset | radare2 filesystem plugin, `mcj` for member reads                                                                |
| FAT, ext2/3/4, NTFS, HFS and HFS+  | [Disk image forensics](../../README.md#disk-image-forensics) for deleted entries, allocation and recovery                       | Filesystem plugin with the requested operation. Checked recovery uses `mgxj`. Slack search requires ext support. |
| Filesystem history                 | [File versions and journal records](../../R2FOLLOWUPS.md#disk-image-forensics)                                                  | Plugin with `mivj` and `mcvj` support for versions. Journal views require an internal ext3 or ext4 journal.      |
| LZ4 frames and LZMA-Alone          | [Measure a stream and preview decoded bytes](../../README.md#look-inside-a-filesystem-or-compressed-stream)                     | radare2 with `prgj` and the corresponding `liblz4` or `liblzma` library                                          |
| Local YARA rule sets               | [YARA checks](../../README.md#check-a-file-with-yara) for loaded rules and matching names                                       | r2yara and trusted rules                                                                                         |
| Saved Linux ELF cores              | [Saved ELF cores](../guides/native/recorded-crashes.md) for mappings, thread sections and signal notes                          | radare2 for loader views, built-in reader for notes                                                              |
| Debug information                  | [DWARF](../../README.md#file-inspection-and-dwarf) for compilation units, source lines, signatures, variables and types         | radare2 and matching debug information                                                                           |
| .NET assemblies                    | [Android and managed files](../../README.md#android-and-managed-files) for method signatures, MSIL and inferred C#              | radare2 for CIL, optional `pdq` from r2dq for C#                                                                 |
| DEX and Android apps               | [Android and managed files](../../README.md#android-and-managed-files) for classes, methods and resources                       | radare2 for DEX, optional APKTool for resources and ADB for device workflows                                     |
| Flutter, Hermes and Unity          | [Plugin checks](../../README.md#files-and-radare2-plugins) for the formats recognized by the installed engine                   | Appropriate radare2 plugin and compatible file version                                                           |
| WebAssembly and other file formats | Try `file_headers` and check the loader before interpreting its results                                                         | radare2 and a suitable loader                                                                                    |
| Local file metadata                | Byte entropy, PE imports and resources, ELF dependencies, Mach-O function starts and IL2CPP metadata                            | Built-in readers                                                                                                 |

Run `r2rea --help` for the commands in this build. For MCP, use the tool
list returned by the running server. A plugin appearing in the inventory
does not establish that it supports a particular file or version.

For symbolic execution results supplied by the analyst, see
[Radius2 version checks and analysis guidance](../guides/native/radius2.md).

## Choosing a deep analysis provider

R2REA uses radare2. Set `REA_R2_COMMAND` to an absolute executable path
when you have multiple installations. See [running from source](../../README.md#run-from-source).
