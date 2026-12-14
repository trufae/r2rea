# YARA rule matches

R2REA uses the r2yara plugin inside radare2. Run
`r2rea doctor --provider radare2` to check for it. To install it, run
`r2pm -ci r2yara`. You can ask your agent to run these commands.

```sh
r2rea inspect-with-radare2 ./sample.bin yara_rules --json
r2rea inspect-with-radare2 ./sample.bin yara_matches --json
```

In MCP, call `inspect_with_radare2` with the local `path` and the same
`operation`. The plugin loads its own local rules. Check the inventory
before interpreting a scan. Only the names under `Matching rules`
in `normalized_result.stdout` are hits. An empty inventory gives no
coverage. Check stderr, completion and truncation in the same result.

Record the rules and their versions separately. The Evidence digest
identifies the scanned file. The plugin may scan large files in chunks,
which can affect rules spanning chunks or depending on whole-file offsets.
