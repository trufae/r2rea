# Static Android APK analysis

Read the application manifest from a local APK with radare2.

```sh
r2rea inspect-with-radare2 ./app.apk apk_manifest
```

For code, inspect the archive and extract each DEX member into a new directory.
Keep its member name so you can trace the results to the right file. A single
APK can contain `classes.dex`, `classes2.dex` and more.

```sh
r2rea inspect-with-radare2 ./classes.dex dex_info
r2rea inspect-with-radare2 ./classes.dex dex_classes
```

Use an address from the selected file for a focused read. These examples use
`0x1c0` as a placeholder. Java decompilation requires the r2garlic plugin.

```sh
r2rea inspect-with-radare2 ./classes.dex dex_method --address 0x1c0
r2rea inspect-with-radare2 ./classes.dex dex_class --address 0x1c0
```

In MCP, use `inspect_with_radare2` with `path`, `operation` and the selected
`address` where needed. Recovered Java is an approximation. Check the
underlying instructions when source details matter.

See [ADB device acquisition](adb-device-analysis.md) for obtaining APKs and
[Apktool resource decoding](apktool-resource-analysis.md) for decoded XML
and resource tables.
