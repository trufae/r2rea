# radare2 follow-ups from R2REA

## Decompiler discovery

Fixed in the local `radare2` repository on `master`, commit
`465d865b2c92bd465369d59ed6e22b3a85b32c2d`. R2REA commit `8d81e0b81`
includes the engine's decompiler list in the doctor JSON.

On macOS arm64 with radare2 6.2.7, `Lcj` listed five core plugins whose
commands were missing from `LD`, `LDj` and `e cmd.pdc=?`. Each command was
available when queried directly. The shared list in `libr/core/cconfig.c`
only recognized a subset of plugin names.

| r2pm package | Core plugin in `Lcj` | Command added to discovery |
| --- | --- | --- |
| `r2decomp` | `decomp` | `pd:vd` |
| `r2hermes` | `core_hbc` | `pd:h` |
| `r2garlic` | `r2garlic` | `pd:G` |
| `r2revng` | `revng` | `pd:r` |
| `pdq` | `pdq` | `pdq` |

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
