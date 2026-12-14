# Reverse-engineering tool integrations

Use `REA_R2_COMMAND` to select radare2 and `REA_RADIFF2_COMMAND` to select radiff2.
See [file inspection and DWARF](../README.md#file-inspection-and-dwarf) for source mappings.

## Radare2

`execute_radare2_command` and `r2rea execute-radare2-command` run one selected Radare2 command against a local artifact. The one-shot profile uses `-N -q -c`, suppressing user rcfiles while leaving plugins available. Commands and plugins run with the REA process user's security context and may access files, the network, or perform other actions. REA preserves raw output and does not claim that command-specific JSON has one universal schema; JSON-producing commands (the `j` suffix) return whatever the installed Radare2 emits.

Use `--asm-arch`, `--asm-bits` and `--asm-cpu` to request a decoder.
Check the engine diagnostics to confirm the installed plugin supports it.
Use `--base-address 0x2000` to map a raw image at that address.
This skips format detection. Inspect the map with `omj`.

R2REA records the selected executable's digest and first version line when
available. A zero exit code alone does not establish that the command
succeeded. An invalid subcommand diagnostic can produce a rejected result.
Check stderr before interpreting an empty response.

```sh
r2rea execute-radare2-command ./program ij
```

Captured stdout and stderr are retained up to a combined limit of 16 MiB by default; `max_output_bytes` selects another bound for the next call. `output_truncated` marks output beyond that limit. One-shot commands use the `command_timeout_ms` budget (120000 ms by default).

Persistent analysis sessions are available through `start_radare2_session`, `radare2_command`, `radare2_session_status`, and `close_radare2_session`. A session runs `radare2 -N -q0` with NUL-delimited frames on every platform; no inferior, TTY, or `/proc` verification is involved because no target is executed. REA never runs analysis automatically — coverage is whatever commands the caller runs, so `aaa` (or a narrower variant) is the caller's first command. Commands inside a session are unrestricted like the one-shot tool and may access files, the shell, network, or loaded plugins; their effects are not bound to Evidence. Command output is returned raw, with `parsed` carrying a best-effort JSON projection when the output parses and the raw output remaining authoritative otherwise. Sessions are bounded: at most 8 concurrent sessions, 16 MiB per frame and per command. Each command uses `command_timeout_ms` when supplied, otherwise `debugger.command_deadline_ms` (launch seed `REA_DEBUGGER_COMMAND_DEADLINE_MS`, default 120000 ms); exceeding a limit stops the session and returns retained partial output. Starting, running, or closing a session in a shared MCP server retires any active binary-analysis session, matching the one-shot tool. The session lives for the lifetime of the REA MCP server process.

```text
start_radare2_session {"path":"/tmp/program"}
radare2_command {"session_id":"…","command":"aaa"}
radare2_command {"session_id":"…","command":"aflj"}
radare2_session_status {"session_id":"…"}
close_radare2_session {"session_id":"…"}
```

Session commands speak the r2pipe2 protocol (radare2 5.9+): each command returns one JSON reply whose `res` field becomes `output`, and `command_error`, `command_code`, and `command_logs` carry the reply's error flag, return code, and log messages. radare2 reports many command failures — for example a missing decompiler plugin or decompiling at an offset with no function — with `error:false` and the reason in `logs`, so `command_logs` is preserved rather than trusting the flag alone. A frame that is not a r2pipe2 reply envelope is treated as a protocol failure and stops the session; a reply that failed before producing output (`error: true` with `logs` and no `res`) is a command failure, not a protocol failure, and keeps the session. Do not request `json:true` in the wrapper: on radare2 6.2.4 non-JSON command output produces invalid reply frames (a bare token or a missing `res` value), so REA keeps `res` as a string and applies its own lenient JSON projection. For `aflj` and `izzj`, a token-saving `summary` projection (reduced fields) accompanies the complete `parsed` value. Both listings still carry the raw output and the complete parse: on a 9.1 MiB `libc++_shared.so`, `aflj` produced 2.25 MB and `izzj` 7.17 MB of JSON, which exceeds the default 10 MiB MCP response budget; raise `REA_MCP_MAX_RESPONSE_BYTES` or use the CLI for targets that size. `start_radare2_session` accepts optional `initial_commands` (at most 16) that run once inside the start admission; a failing initial command closes the session and fails the start, keeping the observations of the commands that already succeeded in `argument_observations`.

Decompilation is available through either surface when the r2ghidra plugin is installed by the user (`r2pm -ci r2ghidra`; REA never installs or manages plugins): run `pdg @ <function>` after analysis. Without the plugin, the failure surfaces in `command_logs`. The r2dec decompiler (`pdd @ <function>`, `r2pm -ci r2dec`) works the same way when installed. Both the one-shot and session profiles set `scr.color=0` so output carries no ANSI escapes.

`compare_with_radiff2` and `r2rea compare-with-radiff2` diff two local artifacts with the radare2-suite `radiff2` tool (`REA_RADIFF2_COMMAND`, default `radiff2`): `functions` maps to `-Cj -A` for a function-level JSON diff (addr/name/size/match rows), `bytes` maps to `-A` for the byte-level text diff. The comparison is read-only with a fixed operation set; Evidence digests cover `path_a` only and `path_b` remains caller-selected without a digest binding. One-shot commands use the `command_timeout_ms` budget (120000 ms by default).

ESIL emulation is available through session commands; REA adds no dedicated tool. A typical workflow on an analyzed binary: `aei` (init VM), `aeim` (init stack), `aeip` (seek to the program counter), `aer PC=<addr>` (set registers; `aer` lists them), then `aes`/`aesu <addr>` to step or step-until, and `ar <reg>` to read state. ESIL is an imprecise interpreter: it cannot emulate syscalls, imports, or SIMD instructions, so scope it to small self-contained chunks such as decryption or unpacking routines.

radare2 leaves relocations unapplied by default (`HINT: Relocs not applied`). REA keeps that engine default, because applying them never changed function or string discovery in measurements and buys cross references at an `aaa` time cost: on macOS Mach-O (`/bin/ls`, `/usr/bin/ssh`) the gain was 0.1-0.3% references for ~2% time, while on a relocation-heavy aarch64 Linux ELF (`libc++_shared.so`, 9.1 MiB) it was +2% references (95,192 → 97,124) for +5% time. When you want the fuller reference set, opt in per command by prefixing `e bin.relocs.apply=true` (for example `e bin.relocs.apply=true; aaa; axtj @ sym.func.main`); large ELF targets benefit the most.

## Configuration and coverage

The [Radare2 transport proposal](radare2-proposal.md) describes separate
experiments with caller-owned HTTP sessions, r2mcp, and decompiler selection.
Those experiments remain isolated from the provider described above.

Provider capture limits are separate from the MCP response budget. A result that fits the provider limit may still exceed the default 10 MiB MCP response budget and return a transport `resource_constraint`. Configure `REA_MCP_MAX_RESPONSE_BYTES` to match a larger client receive buffer when that client supports one; otherwise use retained Evidence/export or complete CLI JSON output. See [MCP response limits](reference/mcp-contracts.md#tool-results).
