# Radius2 version checks and analysis guidance

[Radius2](https://github.com/radareorg/radius2) models binary instructions with
radare2 and uses a solver to reason about symbolic values. It is an optional,
standalone executable. For a build you already have on PATH, run the following
check yourself or ask your agent to run it.

```sh
r2rea doctor --provider radare2
```

The advisory reports a version response from the current terminal. Add
`--json` to see the `radare2-radius2-version` check with its version, status
and diagnostic code. An unknown version can mean the executable is missing,
could not start, or returned an unrecognized response. A version response
establishes that the executable answered its version check. Compatibility
with a particular binary, instruction set or selected radare2 executable
requires separate evidence.

## Decide whether a model will help

Start with static inspection. Use `binary_session` to confirm the binary and
`procedure_info` and `read_function_instructions` to locate the function in MCP.
On the CLI, use `r2rea function FILE FUNCTION` and
`r2rea instructions FILE FUNCTION`. Record the file digest, architecture,
function address, and observed instruction bytes. Check whether a direct read
already answers the question, such as the width and signedness of a comparison.

For source-owned code, a useful question is whether a model agrees with a
known invariant. For example, an unsigned counter used by a progress display
may select a different label below ten. The comparison and both branch
destinations are static observations. A modeled path is conditional on the
input width, starting state and modeled instructions. Use the source or a unit
test as an independent check of the expected result.

## Report a supplied model result

- Identify the exact artifact and function, the tool version, and any assumptions
  about input widths, memory, imports and starting state.
- Describe what the solver reported and distinguish that conclusion from the
  instructions you observed. A satisfying result describes a case under those
  assumptions. A timeout, unsupported instruction, or incomplete exploration
  leaves other paths unresolved.
- Keep the original result with its provenance. Reference the R2REA Evidence
  from static inspection separately from a user-supplied solver result.

R2REA provides the version check, static Evidence and this interpretation
guidance. On the CLI, use `r2rea guidance --query Radius2`. In MCP, call
`search_guidance` with `{"query":"Radius2"}`, then pass the returned locator
to `read_guidance_section`.
