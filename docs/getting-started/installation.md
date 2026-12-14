# Installation and setup

> This reference includes upstream REA workflows. For R2REA, start with
> [supported targets and setup](../reference/supported-targets.md) and check `r2rea --help`.

Run REA, connect your selected agents, and check the tools needed for your task.
Setup previews configuration changes and asks for approval before applying them.
New to REA? The [step-by-step guide on rea.tools](https://rea.tools/get-started/)
walks through setup for your computer and agent; this page is the full reference.

| Task                                  | Section                                                                                                             |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| Connect an agent                      | [Start setup](#start-setup), then [review changes](#review-setup-changes)                                           |
| Run REA without registering MCP       | [One-off CLI use](#one-off-cli-use)                                                                                 |
| Run without npm or Node.js             | [Portable downloads](#portable-downloads)                                                                            |
| Install a Claude Code/Codex plugin    | [Agent plugins and marketplaces](#agent-plugins-and-marketplaces)                                                   |
| Install the Cursor Marketplace plugin | [Cursor Marketplace](#cursor-marketplace)                                                                           |
| Run unreleased code                   | [Run REA from a checkout](#run-rea-from-a-checkout)                                                                 |
| Diagnose one task                     | [Scoped readiness checks](#check-readiness-for-your-task)                                                           |
| Configure an analysis engine | [radare2](../../README.md#native-analysis) |
| Update or remove REA                  | [Maintenance](#diagnose-update-and-remove)                                                                          |
| Resolve a client-specific problem     | [Client configuration](client-configuration.md)                                                                     |

## One-off CLI use

For a one-off inspection, run the CLI from a trusted working directory
outside the target project and any REA source checkout. Package runners may
select a project-local executable before REA starts; see
[Package runners and global installation](#package-runners-and-global-installation).
This does not change agent registrations:

```bash
npx r2rea@latest inspect-artifact /absolute/path/to/archive.zip --json
```

This reads the selected artifact without configuring an MCP client. npm may
prompt to install the REA package for the command; package installation is
separate from MCP registration. See [CLI and Evidence](cli.md) for other
single-command inspections.

Use MCP when the task needs retained Evidence pages, a live provider session,
or several related tool calls. A setup-created MCP registration persists after
the client session ends; stopping the session does not remove the registration.
For opt-in Claude Code use, follow the [project/profile instructions](#limit-rea-to-one-project-or-agent-profile)
and remove the scoped entry explicitly afterward. Other clients have their
own registration and removal steps; REA does not promise automatic temporary
attachment and configuration restoration across clients.

## Portable downloads

GitHub releases attach a portable archive for each supported host. The archive
contains R2REA, its production dependencies, the authored skill, and the
matching official Node.js runtime. npm and a system Node.js installation are
not required.

| Host              | Asset                                  |
| ----------------- | -------------------------------------- |
| Linux x64         | `r2rea-VERSION-linux-x64.tar.gz`       |
| Linux arm64       | `r2rea-VERSION-linux-arm64.tar.gz`     |
| macOS x64         | `r2rea-VERSION-darwin-x64.tar.gz`      |
| macOS arm64       | `r2rea-VERSION-darwin-arm64.tar.gz`    |

Download the archive and `SHA256SUMS` from the release, verify the archive,
then extract it. Use `./r2rea` on Linux or macOS. The directory can be moved
after extraction; run `r2rea setup` from the new location if it moves after
registration. radare2 and optional external tools remain separate
prerequisites. Windows portable preparation remains a manual build lane until
its native artifact passes a clean release build.

See [POSIX portable](portable-posix.md) and
[Windows portable](portable-windows.md) for preparation, moving, and offline
limitations.

## Start setup

```bash
npx r2rea setup
```

Choose the agents to configure, review the proposed paths and changes, and
approve the plan. npm's package-download approval and REA's setup approval are
separate. Setup asks before changing agent configuration or installing Hopper.
Restart the agents named in the completion message. Quit Claude Desktop fully
before approving, because a running app can overwrite the registration; on
Windows, see [where Claude Desktop reads its configuration](client-configuration.md#claude-desktop).

During package resolution, npm may print a deprecation warning for `prebuild-install`
from transitive native dependencies (such as Frida). This warning originates from
the upstream dependency tree and does not affect REA or indicate setup failure.

For the latest published release, use `npx r2rea@latest setup`.
[Package-runner and global-installation options](#package-runners-and-global-installation)
cover explicit versions, Bun, runtime requirements, and the curl wrapper.

## Review setup changes

`r2rea setup` first offers the supported agents in a multi-select. Existing REA
registrations and clients detected on this computer are selected by default;
nothing is written until you approve the reviewed plan. Clients whose
configuration location is unresolved stay unselected. Clients without a
detected configuration can still be selected. If you continue with no client
selected, setup asks you to confirm, because no agent will be able to use REA.
Explicit `--client` flags skip this question.

Setup adds MCP access for selected clients. It installs REA's bundled workflow
with those integrations by default; use `--skill=false` to omit it. If no agent
is selected, setup offers the workflow separately for agents that run REA from
the terminal, installed in `~/.agents/skills`, with No as the default.

After selection, review the plan and approve before REA writes files or
installs Hopper. The terminal review lists each change, the file or folder it
touches, any backup it keeps, anything to do first (such as quitting Claude
Desktop), and the download sources and commands of software it installs. `r2rea setup --dry-run --json` with the same choices reports each
action's full detail, including the registration command, detected provider
environment, and package integrity. The approval view also shows known manual
completion steps for selected clients, such as Grok Bot's hosted connector.
Approving the local changes does not complete those manual steps. You can cancel
at any prompt.

Before applying changes, REA checks your current configuration. The plan lists:

- each detected agent configuration path;
- each selected REA skill destination;
- external software, network origins, integrity evidence, and package-manager
  commands.

Malformed or unsafe existing configuration blocks the whole transaction before
Hopper installation or any file write. Declining or pressing Ctrl-C makes no
changes. Client configuration files and bundled skill files have separate
publication and recovery paths; the guarantees in this paragraph apply to
client configuration. See [skill destinations](#skill-destinations) for skill
rollback limits. Agent configuration writes preserve unrelated entries and comments,
create backups, stage changes in a private directory, and verify their result.
Before publication, they refuse detected changes to the selected configuration.
Replacement uses an explicit destination under the selected canonical parent;
it does not follow a newly inserted destination symlink. First-run setup uses
an exclusive hard link and fails without overwriting a newly created destination;
filesystems without hard-link support cannot publish a first-run configuration.
Setup and uninstall retain an existing `.rea.backup` rather than replacing the
first snapshot.
If that snapshot differs from the current configuration, setup and uninstall
preserve a verified `.rea.backup.<sha256>.recovery` copy of the current bytes
before editing; setup also previews it. Both snapshots remain available.
When an edit made a backup, a failed uninstall update or restore, and a failed
setup readback or rollback, name the backup path that holds the bytes from just
before that edit.
If setup cannot verify a newly created configuration, it retains the file and
reports manual recovery instead of deleting a pathname that may have changed.
For an existing configuration, setup and uninstall recovery refuse a detected
replacement or edit and name the recovery backup. Quit clients before editing their configuration;
these checks do not lock out another writer modifying the same file in place,
or exclude pathname changes between the final check and publication.
Setup refreshes an existing `rea` registration only when its launcher proves REA
ownership. Foreign or unresolved launcher identity blocks setup before any
backup or write, including an OpenCode legacy entry that migration would remove.
Review the existing launcher and manually rename or remove that registration to
approve replacing it. A launcher of another installed `r2rea` package or
runtime remains owned with a stale state, and setup migrates it to the selected
installation; a path that cannot be resolved remains unknown. Cordis uses
its stable REA entry ID instead of launcher identity.
Setup also retains valid environment overrides in REA's existing server entry,
such as `REA_MCP_OUTPUT_SCHEMA_PROFILE`,
`REA_MCP_MAX_RESPONSE_BYTES`, and `REA_MCP_TOOL_FAMILIES`.
Detected provider settings replace only matching environment keys.
Setup manages REA's launcher, selected provider settings, and recommended timeout
defaults. Codex approval policies, tool selections, and other caller-owned server
settings are preserved. Known malformed policy values block setup before it
writes the configuration or a backup; see
[Codex settings preservation](client-configuration.md#codex-and-devin).
Setup and doctor report a malformed REA environment map or invalid runtime
setting before setup writes files. Repair the named setting in the client
configuration; setup does not silently discard the rest of the map.
Valid overrides keep their original strings. DeepSeek Harness
`!!js` environment expressions remain unevaluated and preserved; registration
alignment does not verify the runtime values those expressions will produce.
For layered OpenCode files, each file's values are checked before merging, while
setting dependencies are checked against the effective merged environment.
Setup preserves each layer's overrides instead of copying inherited settings
into the file it updates.

After setup, REA reports which agents can use it and which analysis tools are
ready, then names the next step: restart the agents it changed, open an agent
that was already connected, or run setup again to choose an agent. When no tool
for compiled programs is ready, it points to radare2. With `--json`, see
`nextStep.addAnalysisTool`.
Failed steps and diagnostics remain in terminal history.

Select exact clients in scripts with repeatable `--client` flags. Each explicit
client skips interactive selection. Use `--all-detected` only when you intend
to configure every detected supported client. Combining `--client` with
`--all-detected` configures both the explicitly selected and detected clients,
even when an explicit client is not detected. Each client is configured once.
`--skill=false` omits the workflow, and `--dry-run` returns a read-only plan
with status `planned` and exit code 0:

```bash
r2rea setup --client codex --client cursor --skill=false --dry-run
```

Prompt UI and progress are written to stderr so stdout remains available for
structured results and pipelines. `NO_COLOR=1` disables color. Use
`--accessible` for sequential, vertically rendered yes/no prompts. Implicit
interactive setup requires stdin, stdout, and stderr to all be terminals; when
any stream is redirected, setup stays non-interactive. Declining or cancelling
returns status `cancelled` with exit code 0.

For automation, `r2rea setup --json` reports the plan and a compact `.doctor`
readiness projection without applying it. Use `r2rea doctor --json` for full
health diagnostics and canonical tool catalog details. Pair
`--yes` with explicit scope such as `--client codex`, or use
`--all-detected` when the broad scope is intended. Without a scope flag,
`--yes` is limited to existing REA-owned registrations; it does not select all
detected clients. An unapproved actual apply reports `needs_confirmation` and
exits 1. Installing missing Hopper non-interactively additionally requires
`--install-hopper`:

```bash
r2rea setup --yes --all-detected --install-hopper --json
```

Client configuration writes detect changes to the file read by setup, including
when a matching recovery backup already exists. A detected conflict reports
`reason: "conflict"` and preserves the newer file; review it and rerun setup.
Rollback likewise requires the file identity and content installed by that
transaction. Requests for the same resolved path are serialized within one REA
process. These checks do not provide an operating-system compare-and-swap or
coordinate arbitrary external writers, so avoid editing client configuration
while setup is applying it.

### Skill destinations

The bundled skill is installed in each selected client's personal skill directory.
See [client configuration](client-configuration.md) for client-specific roots,
profiles, and environment overrides. A mixed selection plans each distinct
destination. Selecting the skill without a client uses `~/.agents/skills`.
Setup leaves existing skill copies in other locations untouched.
Setup refuses symbolic links at the selected skill directory or its managed
`references` directory, matching uninstall and update's ownership rules. Use a
regular skill directory, or select `--skill=false` to configure the client
registration without installing the bundled skill. A non-directory ancestor is
reported as `ENOTDIR`; preserve the blocking file and correct the directory path
before rerunning setup.
The final selected directories are checked before approval and again before
setup changes any client or Hopper installation. Unselected client destinations
do not block other setup choices. Doctor reports linked or non-directory skill
paths as `unmanaged`, names the affected paths, and provides those alternatives;
an unreadable skill identity remains `unknown`. Uninstall retains and reports
files it cannot safely remove, including their ownership manifest.

The skill installer preserves byte-exact backups of changed existing files,
including invalid UTF-8, BOMs, and permission modes, and verifies each published
file through its owned descriptor. Before publication it checks the selected
file identity; first installation uses an exclusive hard link and refuses a
concurrently created destination. Filesystems without hard-link support cannot
publish a first-install skill file.

Rollback restores an existing file only while its published identity, state,
and bytes still match that installation attempt. A recovery backup preserves
the original bytes; it does not authorize overwriting a later user edit or
replacement. Conflicts report the affected paths and recovery backups. If a
newly created skill file cannot be verified, setup retains it and reports manual
recovery rather than deleting by pathname. Staging cleanup failures remain
owned and retryable, and setup does not report installation success while
cleanup is unresolved.

These checks do not lock out another writer modifying the same inode or exclude
pathname changes between the last check and publication. Avoid editing managed
skill files or running another installer while setup applies them.

`r2rea setup --skill-client claude_code --yes --json` refreshes and verifies the
selected skill destination independently of MCP registration selection. The
final `doctor.scope.skill_clients` records which skill destinations were
checked; `doctor.scope.clients` continues to describe required registrations.
An unselected shared skill does not affect a client-only refresh.

`doctor --skill --json` verifies the selected copies against the bundled
instructions and references. Consumers should use `identity.skill.state`,
`installed_version`, and `installed_tool_count` for skill readiness. Catalog
identity is available at `identity.catalog`.

Setup records MCP registrations that launch the installation performing setup
directly: its absolute JavaScript runtime and entry script, followed by `mcp`
(see [MCP Registry](#mcp-registry)). Client starts therefore run that
installation instead of resolving a package. In the same plan, setup installs
the matching skill and on-demand references and adds
`startup_timeout_sec = 30` for Codex and Grok Build when no positive timeout
is already configured. Codex also receives a
`tool_timeout_sec` derived from known provider startup plus operation headroom.

## Limit REA to one project or agent profile

Setup registers REA for the whole client. For Claude Code it writes
`mcpServers.r2rea` in `~/.claude.json` and installs the bundled skill under
`~/.claude/skills`, so every project that Claude Code opens can call REA. To
offer REA's tools only where they're wanted, use one of the routes below.

Both routes control which sessions discover REA's MCP server and skill. They
leave shell commands, filesystem access and network access available. An agent
under the same OS account can run `rea` from `PATH` or `npx` and read other
profiles and REA output. For clean-room separation, use an implementation
environment with filesystem and network restrictions that prevent reading or
fetching REA, the target and analysis output, including through shared
installations and package registries. A separate account or container must
enforce those restrictions.

For Claude Code, check existing default-profile state before choosing either
route. Setup is additive: a previous user-level REA registration and personal
skill remain active in other projects. Back up the default configuration and
REA skill first, then, with `CLAUDE_CONFIG_DIR` unset, remove the REA user
registration with `claude mcp remove --scope user rea` and remove the known
REA-installed `~/.claude/skills/r2rea` directory. Preserve
unrelated registrations and skills. `r2rea uninstall` applies to other clients
as well, so it is broader than this Claude-only migration.

**A separate Claude Code profile.** Claude Code keeps settings, skills and session
history under `CLAUDE_CONFIG_DIR`. Setup follows the same
variable: it writes the registration to `$CLAUDE_CONFIG_DIR/.claude.json` and
the skill to `$CLAUDE_CONFIG_DIR/skills`.
For REA setup, an empty `CLAUDE_CONFIG_DIR` is treated as unset: registration
goes to `~/.claude.json` and the skill goes to `~/.claude/skills`.

```bash
CLAUDE_CONFIG_DIR=~/.claude-rea npx r2rea setup --client claude_code
CLAUDE_CONFIG_DIR=~/.claude-rea claude
```

A new profile may need authentication. Console sign-ins without an API key are
stored outside `CLAUDE_CONFIG_DIR`; see
[Claude Code authentication](https://code.claude.com/docs/en/authentication#log-in-with-multiple-accounts).
Sessions started without the variable use the default profile's registration,
skill and history.

Inline assignments apply only to that command. Keep the same prefix for every
profile check, setup rerun, update, or removal; bare commands use the current
environment and can otherwise inspect or recreate default-profile state:

```bash
CLAUDE_CONFIG_DIR=~/.claude-rea claude mcp list
CLAUDE_CONFIG_DIR=~/.claude-rea npx r2rea doctor --client claude_code --skill --json
CLAUDE_CONFIG_DIR=~/.claude-rea npx -y r2rea@latest setup --client claude_code --dry-run
```

After reviewing an update plan, rerun that same prefixed setup command without
`--dry-run` and approve its exact changes. Profile removal likewise needs the
prefix on `claude mcp remove --scope user rea` and any `r2rea uninstall` command;
keep the broader client scope of uninstall in mind. Restart the selected
profile after changing its registration.

`claude mcp remove` removes only the registration. To remove REA from this
profile without running the broader uninstall flow, first back up the profile's
REA-managed skill directory, then remove
`$CLAUDE_CONFIG_DIR/skills/r2rea` as well. Keep other skills
in the profile intact.

The commands above use POSIX shell assignment syntax. In native Windows
PowerShell, select the profile for the whole setup/launch/check session and
restore the previous selection afterward:

```powershell
$previousClaudeConfigDir = $env:CLAUDE_CONFIG_DIR
try {
  $env:CLAUDE_CONFIG_DIR = Join-Path $HOME ".claude-rea"
  npx r2rea setup --client claude_code
  claude mcp list
  npx r2rea doctor --client claude_code --skill --json
  npx -y r2rea@latest setup --client claude_code --dry-run
  # After reviewing the plan, repeat setup without --dry-run and approve it.
  claude
  # Profile removal, when intended, also belongs inside this selected scope:
  # claude mcp remove --scope user rea
} finally {
  if ($null -eq $previousClaudeConfigDir) {
    Remove-Item Env:CLAUDE_CONFIG_DIR -ErrorAction SilentlyContinue
  } else {
    $env:CLAUDE_CONFIG_DIR = $previousClaudeConfigDir
  }
}
```

Use PowerShell for these Windows examples rather than pasting POSIX assignments
into cmd.exe. Keep profile updates, readiness checks and removal inside the
same selected environment; the `finally` block restores the previous profile
or unsets the variable when it was absent.

**One project.** Install without configuring Claude Code: use the curl
installer's `--no-setup`, or run setup only for other clients. Then register
REA from the project directory at Claude Code's local scope.

This route uses the default Claude profile. Keep `CLAUDE_CONFIG_DIR` unset for
the entire local lifecycle: registration, backup, listing, version replacement
and removal. In POSIX shells run `unset CLAUDE_CONFIG_DIR`; in PowerShell run
`Remove-Item Env:CLAUDE_CONFIG_DIR -ErrorAction SilentlyContinue` before these
commands. Record an existing selection first if you intend to restore it after
finishing. The configuration path below is the default profile's
`~/.claude.json`; a different active profile uses its own config root instead.

Register with the variable unset, substituting the absolute runtime and entry
script from your existing installation or setup dry-run:

```bash
claude mcp add --scope local r2rea -- "/absolute/path/to/node" "/absolute/path/to/rea/scripts/rea.mjs" mcp
```

On native Windows, use the same project directory and absolute paths:

```powershell
claude mcp add --scope local r2rea -- "C:\Program Files\nodejs\node.exe" "C:\tools\rea\scripts\rea.mjs" mcp
```

Local scope stores the entry under that directory's path in `~/.claude.json`,
so other projects don't load it. This route doesn't install the bundled skill.
Avoid `--scope project`, which writes `.mcp.json` into the repository where it
can be committed or copied. `r2rea doctor` and `r2rea uninstall` read only the
user-level entry, so they don't report or remove a local-scope registration;
remove it with `claude mcp remove --scope local rea` from the same directory.
`r2rea update` doesn't refresh it either, so it continues using the selected installation.
To move it to a newer release, first back up the project entry in
`~/.claude.json` and record its environment and other metadata. In particular,
preserve caller-selected overrides such as `REA_MCP_OUTPUT_SCHEMA_PROFILE` and
`REA_MCP_MAX_RESPONSE_BYTES`, and `REA_MCP_TOOL_FAMILIES`. Run `claude mcp remove --scope local rea` from the
same directory, then recreate it with the platform-appropriate command above
and the new version. Reapply every recorded environment value with Claude
Code's `mcp add --env NAME=value` options and restore any other retained entry
metadata before restarting the project session. Removal and re-addition do not
preserve these values automatically. Running setup for Claude Code instead
would add a user-level entry for every project.

Check the separate profile with the prefixed `claude mcp list` above and compare
with the default profile with `CLAUDE_CONFIG_DIR` unset. For local scope, run
`claude mcp list` from the selected project and again from another project.

## Check readiness for your task

Run `r2rea doctor` when you need diagnosis. It reads host prerequisites and agent
configuration without changing them. Without options, it audits every detected
registration, the installed skill and optional analysis engines; its overall
`healthy` value can be false while your chosen workflow works. An audit-wide
report lists its checks once, in `checks`, and has no `scope_checks`. A passing
provider check in `providerInspections[].checks` has
`classification: "healthy"` and `code: null`; only a failing one carries a
failure class. A top-level check can pass with `classification: "unknown"`,
such as `registration_environment:<client>` when doctor cannot establish what
the client passes. `--filter-output` applies to an unhealthy report as to a
healthy one, including inside the `--full-output` envelope, which still has
`ok: false`, and the exit status is still 1:
`r2rea doctor --filter-output healthy --json` prints `false`. JSON Lines output
frames an unhealthy report whole as an error record.

Doctor's `providerInspections` are host-level engine and registration checks,
not a readiness row for every advertised MCP adapter surface. `tools/list`
remains the complete stable catalog. Call `binary_session` with `{}` before
choosing an operation; it works before a target is opened, and
`result.tool_availability` reports per-operation availability, reasons and
client requirements for the current session state. It does not guarantee that
a particular caller-supplied input will be valid. See
[MCP discovery](../reference/mcp-contracts.md#identity-and-discovery).

Select the part you want to check:

| Task                                | Readiness check                                                            |
| ----------------------------------- | -------------------------------------------------------------------------- |
| Static JavaScript/Electron analysis | Run `r2rea analyze-javascript-application PATH --json` directly.             |
| One analysis engine                 | `r2rea doctor --provider radare2 --json` |
| One agent registration              | `r2rea doctor --client codex --json` (see [client IDs](#supported-agents))   |
| Installed workflow instructions     | `r2rea doctor --skill --json`                                                |
| Desktop app environment builds      | `r2rea doctor --provider desktop_build --client claude_code --json`          |

A scoped report has `scope.mode: "explicit"`. Its `scope_checks` determine
`healthy` and the exit status. Other checks appear in `informational_checks`;
`environment_healthy` summarizes the full audit. `--target` adds a target check,
but the report remains audit-wide unless a scope option is also supplied.

Without a scope option, `healthy` also counts clients and providers you never
set up, so a working setup can report `healthy: false`. The audit-wide report
then includes `configured_scope`: the registered clients (any registration state
except missing or manual), the configured or discovered providers, and the skill
when any selected copy is installed, even partially. Its `healthy` is judged
from the facts the matching explicit scope collects, so a single client's
recorded provider settings and that client's skill copies apply rather than the
terminal's, and it becomes false when doctor's own cleanup fails.
`failing_checks` lists the checks that make it unhealthy, with their detail and
remediation, and is empty when it is healthy. `argv` holds the exact arguments
of the `r2rea doctor` invocation that reports that scope, starting with
`npx -y r2rea@<version>` or `bunx r2rea@<version>`, pinned to the
running release, when doctor was launched that way, and passing a target as
one `--target=<path>` argument. `command` is the same invocation quoted for
PowerShell on Windows and for POSIX shells elsewhere. `configured_scope` is
omitted when no client or provider is set up.

With one selected client, doctor checks radare2 using the settings recorded
for that client over the inherited environment. An unreadable registration or
unresolved setting can leave availability unknown. With no registration,
doctor checks the terminal settings. A client-started
server may receive a different environment, which doctor cannot observe. When an available
provider relies on a setting that a registration's file does not record, or
records with other text, doctor adds a non-blocking
`registration_environment:<client>` check with `classification: "unknown"`. The
setting names appear in that registration's `provider_settings`. Selecting the
client or an affected provider places the check in `scope_checks`; it never
changes `healthy`, because the client may still pass the setting on. Preview
`r2rea setup --client <client-id> --skill=false --dry-run` from that terminal and
approve it to record the settings, then restart the client. To see what the
running server can use, call `binary_session` in the client and read
`result.tool_availability`. For Hopper, only an explicit `HOPPER_LAUNCHER_PATH`
is compared.

An invalid `REA_LOG_LEVEL` fails every scope, including one client or the
installed skill, because the executable rejects it before any command. A
selected client also fails for any setting that MCP startup rejects. A
skill-only report leaves them informational.

Follow the remediation for the failed check. If a native target has several
available providers, choose one with `--provider` on the CLI or `provider_id`
on `open_binary`. A `capability_unavailable` failure carries
`details.selection_reason`: `ambiguous` asks you to choose from
`details.candidate_ids`, while `provider_unavailable` asks you to repair the
selected engine. See [provider selection](cli.md#choose-a-provider).

### Linux owned-process prerequisite

On Linux, REA's shared process supervisor requires a procps-compatible `ps`
for ownership checks before launching a child. Firmware tools
and static JavaScript/Electron analysis use these checks. REA runs the first
executable of `/bin/ps`, `/usr/bin/ps` and `/run/current-system/sw/bin/ps`
(NixOS), and searches its own `PATH` only when none exists, so a wrapper or
agent `PATH` cannot replace the system `ps`. On macOS REA always runs
`/bin/ps`. Install your distribution's `procps` or `procps-ng` package before
running those workflows. A missing or incompatible command causes a refusal
before the supervised child starts; its message and `ps_command` and
`ps_source` diagnostics name the `ps` REA ran.

The public error code varies by caller: `capability_unavailable`,
`provider_unavailable` or `execution_failure`. Some provider adapters report
only a generic startup error. Check this prerequisite before following
provider-specific recovery advice.

`binary_session` still returns status on such a host. Providers that need
`ps` to launch a child process report why they are unavailable.

## Diagnose, update, and remove

`r2rea doctor --json` is strictly read-only. `r2rea update` updates only the npm or Bun global installation that owns the running CLI. Source checkouts and package-runner copies must be updated through the mechanism that owns them; a fresh package-runner invocation can use `npx r2rea@latest` or `bunx r2rea@latest`. `r2rea uninstall` removes only REA-owned agent registrations and skill files; `--purge-data` additionally removes REA cache and state paths.

```bash
r2rea update
r2rea uninstall
r2rea uninstall --purge-data
```

Uninstall preserves Hopper, Node.js, Evidence files, captures, unrelated skills
and other MCP servers. Uninstall and `--purge-data` leave the saved provider
settings file `r2rea.json` in place and can run when it is malformed. Purging
removes cache and state under `~/.r2rea`, the macOS process helper cache or
the Linux Hopper release cache. Upstream REA directories stay in place.
A client configuration that is malformed, unreadable, or at an unsafe
path stops the operation before anything is removed when that client's
product applicability is established or unresolved. Shared registration
storage such as `~/.agents/mcp.json` whose product cannot be established
(for example when FreeBuff and ZCode discovery directories are absent) is
retained unchanged and does not block other REA removals, including cache
and state deletion with `--purge-data`. A client that fails while being
updated stops the remaining removals. Uninstall reports each candidate
`configuration_path` with its outcome. A client with multiple files keeps
their individual `actions` alongside its aggregate status and detail,
including earlier removals when a later file fails. The paths name
the discovered configuration candidates, not resolved physical file identities.
If resource cleanup remains incomplete, uninstall reports a failed
`uninstall_cleanup` item alongside the completed removals, with a structured
`cleanup` observation naming the outstanding resources. An embedded host retains
the exact cleanup owners: retrying that host's `close()` updates previously
returned cleanup observations when release is confirmed. A new CLI invocation
does not inherit those owners; inspect the reported resources before proceeding.
For JSON clients, uninstall removes every repeated `rea` member in the effective
server table only when each registration is REA-owned. An unowned earlier
member, or an unowned OpenCode V1 entry that removing V2 would expose, stops
preflight before any
removal. Repeats inside an inactive earlier copy of the server table stay
unchanged. A purge path that is a
symbolic link is retained and reported rather than followed. Uninstall checks
REA's managed shared and Claude Code personal skill locations. See the
[CLI guide](cli.md#output-and-exit-status) for exit statuses.

### Missing dependencies in an npx installation

If REA exits with `ERR_MODULE_NOT_FOUND` before `doctor` can produce a report,
inspect the missing path in the error. A path under npm's `_npx/<key>/node_modules`
identifies a package-runner installation. In [#5259](https://github.com/trufae/r2rea/issues/5259),
the missing file was `@modelcontextprotocol/client/dist/index.mjs`. That file is
present in a clean Windows installation of REA 6.7.0; its absence alone does not
establish an incompatible dependency release or explain how the file went missing.

`npm cache verify` checks npm's downloaded content cache; it does not restore
missing files in an already extracted npx installation. Repeating the same npx
command can reuse that incomplete installation. To reinstall only the affected
entry:

1. Stop the REA processes and agent clients using that entry. In the same shell
   environment as the failing command, identify the cache and its entries:

   ```powershell
   npm.cmd config get cache
   npm.cmd cache npx ls
   npm.cmd cache npx info REA_CACHE_KEY
   ```

   Replace `REA_CACHE_KEY` with the key from the failing `_npx` path. Check that
   `info` reports that location and the expected `r2rea` version. Its
   `valid` label describes the cache entry metadata, not the presence of every
   installed file. These subcommands require npm with `cache npx` support.

2. Remove that specific entry and rerun the affected version with registry
   access. For the version reported in #5259:

   ```powershell
   npm.cmd cache npx rm REA_CACHE_KEY
   npx.cmd --yes r2rea@6.7.0 doctor --json
   ```

   Keep the key argument: this recovery does not require clearing all npm caches
   or deleting REA configuration, skills, or Evidence. On Linux/macOS, use `npm`
   and `npx` without `.cmd`. A JSON doctor report confirms startup recovered;
   it can still exit nonzero for missing analysis engines or registrations.
   Restart the affected agent after repairing its cache entry.

If a fresh installation still loses the file, retain the error, REA/Node/npm
versions and installation details in the issue. Check installation logs and,
on Windows, security software's protection history before attributing the cause.
Do not rename `index.cjs` to `index.mjs` or disable protection to make startup pass.

### Update the owning installation

Read-only metadata and version checks time out after 10 seconds. This does not
interrupt a package installation already in progress. If a probe cannot be
stopped, the updater reports a cleanup failure.

If the terminal's progress stream closes unexpectedly, the updater continues
draining output so the package manager can finish. If you see a progress error,
check `r2rea --version` before retrying. The installation may have completed.

`r2rea update` installs the exact resolved
release into the npm prefix or Bun global directory that owns the running
package, then checks the new executable's version before reporting success.
That verification covers the CLI version. Separately, `optionalProviderReadiness`
reports whether the installed Frida module loads in a fresh Node process, in
both human and structured output. Loading the module does not establish device
access or instrumentation readiness. An unavailable optional provider keeps a
verified update successful (`updated`, exit 0). An already-current owned
installation is checked again without reinstalling; an unidentified installation
has no readiness result.

Updates keep dependency lifecycle scripts disabled. If Frida cannot load,
inspect the returned diagnostic, recovery arguments and working directory.
The manual recovery command runs only the resolved Frida package's install
script, including when the dependency is hoisted; it may download or build the
native binding. The updater never runs that command. Rerun `r2rea update` after
repair to check readiness. An absent optional dependency requires reinstalling
REA with optional dependencies included. A failed or unparseable probe remains
`unknown` and does not imply that a binding is missing.

The updater does not reopen onboarding. For npm installations, release lookup and
installation both use npm's configured registry. Bun global updates require
Bun 1.2.17 or later, which introduced `bun info`. The updater checks `bun --version`
first and stops with an instruction to upgrade Bun manually if the version is
older or cannot be parsed; it does not upgrade Bun itself.
For supported Bun global installations, `bun info` and
`bun add --global --ignore-scripts` use Bun's configured registry
and run inside the owning Bun global directory (`BUN_INSTALL_GLOBAL_DIR`, else
`$BUN_INSTALL/install/global`, else `$XDG_CACHE_HOME/.bun/install/global`,
else `~/.bun/install/global`), never in the caller's current project. A Bun
global directory without its `package.json` is not treated as an owned
installation, because Bun would install into the nearest ancestor project
instead.
Its maintenance plan selects only existing REA registrations and an already
installed REA skill. A client whose configuration location or registration
cannot be resolved is left unmaintained and named with its own recovery; the
other clients are still maintained. Run the returned scoped setup command to review and approve
those changes, then restart affected agents. The plan is returned in terminal,
non-TTY, and JSON modes without applying configuration changes.

## Released package and main

For a Windows x64 directory with its own Node runtime and production
dependencies, see [Windows portable preparation](portable-windows.md). The
preparation machine needs the development toolchain; the resulting directory
starts without npm on the destination machine. External analysis engines remain
separate prerequisites.

Repository main documents its current code and generated catalog. `@latest`
selects the npm release, and managed MCP registrations bind the installation
that performed setup. Installing newer instructions does not update a
running server or its registration.

A source build or a later release is required for functionality added to main
after the installed release. Package startup alone does not verify a provider's real
platform workflow.

To check the published version, run `npm view r2rea dist-tags.latest`.
Use the connected server's actual tool list and advertised input schemas for
feature selection. The same package version string in a development checkout
does not establish that its bytes match the npm tarball. Update a registration
through a reviewed, scoped setup plan, then restart/reconnect the agent.

### Run REA from a checkout

To run code that is not released yet, build a checkout with the Node.js
version in `.nvmrc`:

```bash
git clone https://github.com/trufae/r2rea.git
cd rea
npm ci
npm run build:cached
```

These commands do not build the Windows x64 native addon or its manifest.
Windows workflows that need native controls require the extra step in
[Windows source checkouts](https://github.com/trufae/r2rea/blob/main/CONTRIBUTING.md#windows-source-checkouts).

On hosts where Turborepo does not ship a binary (such as FreeBSD), run
`npm run build:direct` instead of `npm run build:cached` (and after `git pull`).
See [FreeBSD and other non-Turborepo source checkouts](https://github.com/trufae/r2rea/blob/main/CONTRIBUTING.md#freebsd-and-other-non-turborepo-source-checkouts)
for the produced artifacts and available checks.

Then run `npm link` once in the checkout to put its `rea` on your `PATH`, or,
wherever these docs say `rea …`, run
`node /absolute/path/to/rea/scripts/rea.mjs …`. Setup run this way registers
the checkout's `scripts/rea.mjs` with your agents.

Avoid `npx r2rea` from inside this checkout. Its package name is
`r2rea`, so npm can select the checkout, including when the requested
version matches it. If the checkout's `rea` command is unavailable, the launch
fails. Use the linked `rea` or
`node /absolute/path/to/rea/scripts/rea.mjs` forms above. Run setup through
that entrypoint to register the checkout for your agent.

After `git pull`, run `npm ci` and `npm run build:cached` again. If the
checkout's skill changed, refresh each installed copy before restarting its
agent. For example, preview and review the Claude Code skill changes:

```bash
r2rea setup --skill-client claude_code --dry-run --json
```

Then apply the reviewed changes with `r2rea setup --skill-client claude_code --yes --json`.
Substitute the relevant skill client; use the checkout's
`node /absolute/path/to/rea/scripts/rea.mjs` form if `rea` is not linked. For desktop builds, also pack the [build computer's runtime
archive](../desktop-build-computer.md#requirements) again.

## Skill-only installation

```bash
npx skills add trufae/r2rea --skill r2rea
```

This installs agent instructions and bundled references, not REA MCP
registration or analysis engines. Follow the skill's
[conditional connection guide](https://github.com/trufae/r2rea/blob/main/.agents/skills/r2rea/SKILL.md#choose-a-starting-point).
Working tools can be used immediately. If tools are missing, inspect the current
client's registration with `doctor --client codex --json` (substitute its client
ID), then plan repairs with `setup --client codex --dry-run --json`. Show and
approve the exact changes before applying that scope. An aligned registration
with tools absent from the active session needs a restart/reconnection;
`doctor` checks files and prerequisites, not the live agent connection.

Guided setup installs the package's matching skill by default. The skills.sh
route can select newer repository instructions, so follow actual server schemas
and the release boundary above. Static JavaScript CLI inspection can proceed
while MCP is unavailable:

```bash
npx -y r2rea@latest analyze-javascript-application /absolute/path/to/app --json
```

It returns the complete Evidence record directly and requires no native engine.
Provider failures in doctor do not prevent unrelated target-free tools. To check
readiness for one task instead of auditing every integration, see
[Check readiness for your task](#check-readiness-for-your-task).

## Supported agents

Setup can configure these clients for REA's local MCP server. Grok Bot uses a manual
hosted connector; see [its configuration](client-configuration.md#other-client-settings).

| Client                    | `--client` value        |
| ------------------------- | ----------------------- |
| Claude Code               | `claude_code`           |
| Claude Desktop            | `claude_desktop`        |
| Codex                     | `codex`                 |
| Cursor                    | `cursor`                |
| CodeBuddy                 | `codebuddy`             |
| Cline CLI                 | `cline`                 |
| Gemini CLI                | `gemini_cli`            |
| Windsurf                  | `windsurf`              |
| Devin                     | `devin`                 |
| OpenCode                  | `opencode`              |
| Antigravity               | `antigravity`           |
| GitHub Copilot            | `copilot_cli`           |
| Command Code              | `commandcode`           |
| Qwen Code                 | `qwen_code`             |
| Kimi Code                 | `kimi`                  |
| VS Code (Local harness)   | `vscode`                |
| Grok Build                | `grok_build`            |
| OMP                       | `omp`                   |
| Pi                        | `pi`                    |
| Hermes                    | `hermes`                |
| Qoder                     | `qoder`                 |
| Factory Droid             | `droid`                 |
| Trae                      | `trae`                  |
| WorkBuddy                 | `workbuddy`             |
| LM Studio                 | `lm_studio`             |
| ZCode                     | `zcode`                 |
| DeepSeek Harness          | `dsh`                   |
| FreeBuff                  | `freebuff`              |
| Cline VS Code extension   | `cline_vscode`          |
| Cline in VS Code Insiders | `cline_vscode_insiders` |
| Cline in VSCodium         | `cline_vscodium`        |
| Cline in Cursor           | `cline_cursor`          |
| Cline in Windsurf         | `cline_windsurf`        |
| Kiro                      | `kiro`                  |
| Mastra Code               | `mastracode`            |
| Zed                       | `zed`                   |
| Amp                       | `amp`                   |
| MCPorter                  | `mcporter`              |
| fx                        | `fx`                    |
| Junie                     | `junie`                 |
| Goose                     | `goose`                 |
| Kilo Code                 | `kilo`                  |
| Mistral Vibe CLI          | `vibe`                  |

Some clients require a minimum release.
`droid`, `dsh`, `kimi`, `qoder`, `trae`, `workbuddy` and `zcode` require
`r2rea@6.5.0` or later. `freebuff` requires 6.8.0 or later; older releases
reject `r2rea setup --client freebuff` as an unsupported client. `lm_studio`
requires a release after 6.8.0. `cline_vscode`, `cline_vscode_insiders`,
`cline_vscodium`, `cline_cursor`, `cline_windsurf`, `kiro`, `mastracode`, `zed`,
`amp`, `mcporter`, `fx`, `junie`, `goose` and `kilo` require a release after
6.9.0. `vibe` requires a release after 7.0.0. Setup never selects
`mcporter` from detection, because MCPorter already imports the registrations
setup writes for other clients; select it with `--client mcporter`.

See [client configuration and troubleshooting](client-configuration.md) for
configuration paths, profiles, trust policies, and schema-limit workarounds.

### Mistral Vibe CLI

`r2rea setup --client vibe` manages a named `[[mcp_servers]]` stdio entry in
`~/.vibe/config.toml` (or `$VIBE_HOME/config.toml`). To register REA manually
when `rea` is on `PATH`:

```bash
vibe mcp add r2rea --transport stdio --command r2rea --arg mcp
```

Setup writes user-level configuration only (not project `.vibe/config.toml` or
remote admin configuration). When `enable_mcp = false` is set in `config.toml`
(or `VIBE_ENABLE_MCP` disables MCP), Vibe blocks MCP tools and native
registration commands; setup refuses to report a usable registration and
`r2rea doctor` explains why it is unavailable. See
[Mistral Vibe CLI configuration](client-configuration.md#mistral-vibe-cli) for
details and limits.

### DeepSeek Harness

See [the Cordis patch and launcher setup](client-configuration.md#deepseek-harness).

### llama.cpp

llama-server can launch REA through its native stdio MCP configuration. This is
a manual connection, not an automatic setup client ID. See the
[local model setup](client-configuration.md#llamacpp).

### Other client settings

See [OpenCode, Grok Build, and Grok Bot settings](client-configuration.md#other-client-settings).

## Hopper

Hopper is separate commercial software with its own license. Its free demo has
vendor-defined limits, and a paid license is optional. REA reuses any detected
installation and preserves Hopper during uninstall.

The automated Hopper installer supports macOS 12+, subject to the minimum
macOS version of the current Hopper release, and x86_64 hosts running
Ubuntu 24.04+, Fedora 41+, Nobara 44+, Arch Linux, CachyOS, or Omarchy. The
official Linux packages are x86_64-only, so setup does not offer Hopper on other
Linux architectures. REA itself runs on any
Linux distribution with a recognized apt, dnf, or pacman package family, where
an existing Hopper launcher is selected through `HOPPER_LAUNCHER_PATH`.

Bazzite uses RPM packages, but REA does not install Hopper automatically on it.
Setup skips the Hopper offer because Bazzite is outside the supported host list,
regardless of whether Xvfb is installed. Bazzite documents
[containers for installing Linux packages](https://docs.bazzite.gg/Installing_and_Managing_Software/Containers/).
If using a container, check its distribution and architecture against the list
above. Install REA and Hopper in that container, give it access to the files you
want to analyze, and configure your agent to launch REA there. Verify installation
and analysis before relying on that workflow.

`r2rea doctor` checks health; it does not offer to install Hopper. Run `r2rea setup`
for installation. Setup cannot prompt when its output is redirected or during a
container image build. To approve Hopper installation without prompts, run
`r2rea setup --yes --install-hopper`.

If a Hopper request fails on macOS or Linux, the setup result's `download`
field names the request (`release_feed`, `package` or `public_key`), its `url`,
and the observed outcome `kind`: `http_status` with `httpStatus`, `timeout`,
`network`, `response_too_large`, or `url_refused`. The remediation names the
same URL and outcome. HTTP 404 or 410 means the file is missing, so an
immediate retry is unlikely to help; 5xx, 408 and 429 indicate a temporary
service failure. The status does not establish the underlying cause or guarantee
that retrying will succeed. Doctor and Linux launches report the same request
and status when publisher verification cannot download the current package.

Hopper metadata and package downloads require HTTPS throughout the redirect
chain; a redirect to HTTP or to a URL carrying credentials is refused before
that destination is requested, and those credentials are not reported.
A package download fails when no bytes arrive for 30 seconds or when it has not
finished within 15 minutes, so a slow connection that keeps delivering bytes can
complete. Release metadata and the publisher key keep a 10-second limit. A
`timeout` failure reports the `limit` it reached (`stalled` or `deadline`), its
`timeoutMs` and the `receivedBytes` before it stopped.

On macOS, approved setup downloads the official DMG, checks its published size
and digest, validates the application bundle, and atomically installs it to
`~/Applications/Hopper Disassembler.app`. REA then opens Hopper so the
operator can choose its demo mode or activate an existing license. Homebrew and
administrator access are not used.

Each Hopper release declares its own minimum macOS version, so the setup plan
cannot confirm support before approval. Setup compares this Mac's version with
the release metadata's `deployment_target` before downloading the DMG, and with
the signed application's `LSMinimumSystemVersion` before copying it. If this Mac
is older, setup fails with `incompatible_host_version`, names both versions, and
installs nothing. Update macOS, or install a Hopper release that supports this
macOS version yourself and set `HOPPER_LAUNCHER_PATH`. An existing Hopper
installation is not checked against the current release's minimum.

The Hopper launcher action used by REA creates a document from an executable;
its supported command-line interface does not attach to an already-open
document. While another live REA session owns the same target and loader
profile, a second session reports the owning run ID instead of opening a
duplicate document. On macOS, closing the owning REA session releases this guard;
Hopper keeps its document open. A later REA session can therefore open another
document for the same target. REA does not currently identify, focus, or reuse
that existing GUI document, and the supported launcher exposes no attach or
reuse action for it.

REA currently declines saved Hopper database (`.hop`) targets on macOS because
the native `open database` launch route does not run REA's bridge script. To
analyze that program with REA, select its original executable as the target and
open it through Hopper; this starts the supported bridge route. This does not
recover database-only annotations or analysis changes. Saved-database analysis
on Linux continues to use its supported demo-launch route.

Hopper lease directories must be readable and owned by the current user.
REA validates and secures an opened directory before reserving a lease. If
opening that directory fails with a permission error, the diagnostic identifies
the path and recovery steps while leaving its permissions unchanged. Check
ownership and parent-directory access, then restore owner-only read, write, and
search permissions (`0700`) on a directory you own before retrying.

On supported Linux distributions, approved setup verifies Hopper's official
`.deb`, `.rpm`, or Arch package before invoking the native package manager.
On apt systems, Hopper's runtime dependencies are installed with
`--no-upgrade` in their own transaction, so setup does not name an
already-installed dependency as an upgrade target. apt can still upgrade a
package that the Hopper package or the Python library repair requires at a
newer version. Arch's `pacman -S --needed` still updates an outdated
dependency.
The official release feed selects the current public demo without a version
pin. REA verifies the package's detached PGP signature against Hopper's stable
primary fingerprint `7C2D73BAFAF5B9A710A69DA1A26DF815099B1BCD`, then checks
that the signed package and installed launcher agree with `main_exe_hash`.
Rotating signing subkeys remain bound to that primary identity.
The feed row itself is not PGP-signed; doctor labels its display version as
`reported_release_version`, separately from the authenticated launcher identity.

Even a correctly signed package can contain a launcher whose hash disagrees with
the feed. REA stops before installing that package. When reporting this error,
include the release version, package format and both hashes from the diagnostic.
Each format needs its own check: a matching Ubuntu DEB does not establish that
the Fedora RPM matches.

The approval plan includes the caller-selected cache location. Approved setup
retains the signed archive, public key and release metadata under
`${XDG_CACHE_HOME:-$HOME/.cache}/rea/hopper-releases/<launcher-sha256>`.
An empty `XDG_CACHE_HOME` uses `$HOME/.cache`. Approved setup can repair a
damaged caller-owned entry after authenticating a fresh package; the previous
entry is preserved beside it as `<launcher-sha256>.backup-<id>`. Ordinary doctor
and launches reject damaged evidence and never repair it implicitly.
Approved publications of the same canonical cache entry share a process-backed
lease. Concurrent setup waits without moving another writer's evidence; a
failed replacement restores the previous directory when possible and reports
any retained backup path. Unavailable reads or native inspection tools do not
authorize replacing existing evidence.
Doctor and launches authenticate this evidence for offline use; an editable
digest receipt alone cannot authorize a launcher. Verification reuses at most
eight immutable package proofs per process, keyed by the complete package,
key, signature, package format and expected launcher digest. Cached file reads
still check identity and content. Without retained evidence, inspecting an
existing install requires the matching current official package and network
access. Successful live inspection can be reused within that process after
rehashing the launcher; it does not write a persistent cache or claim that a
previously observed release is still the latest. Older uncached builds require
an approved update while the feed exposes only its current release.

REA runs the supported demo build on a private Xvfb display and selects Hopper's
offered demo mode for each analysis session; it does not require the user's
desktop display. Unattended package-manager access requires
`--yes --install-hopper`. If the host exposes `/tmp/.X11-unix` as an immutable
mount, REA first verifies the conflict and then uses an unprivileged user and
mount namespace with a private mode-1777 tmpfs over that directory only. The
host mount and the rest of `/tmp` remain unchanged; this fallback never invokes
`sudo`. `r2rea doctor --provider hopper --json` reports the selected
strategy and both host and effective mount facts.

You do not need to start a separate `Xvfb :99` server. REA starts and manages its
own display. After installation, run `r2rea doctor --provider hopper --json` and
check `hopper-demo-runtime` for display and Python problems. Setup also runs these
health checks: installing the package is only one step toward a working provider.

If an image build ends with `exit status 1`, read the setup output immediately
before that summary to find the failing step. On minimal Ubuntu images, run
`apt-get update` before setup if an earlier layer deleted the package indexes.
REA's package installation commands do not refresh those indexes.

Hopper also embeds Python; the Python executable and standard library alone
are insufficient on Ubuntu. Approved setup checks the system interpreter
at `/usr/bin/python3` and, when necessary, installs its matching
`libpython3.X` package, then verifies that its shared library can load.
APT resolves the concrete package (for example, `libpython3.12t64` on Ubuntu
24.04). Doctor includes these fresh observations in the `embedded_python`
details of its `hopper-demo-runtime` check, alongside the private-display
diagnostic. Failed inspections remain unknown rather than proving a library
absent. Run `r2rea setup --yes --install-hopper` to repair a supported install.
This prerequisite check does not launch the bridge or validate a custom Python
interpreter configured inside Hopper; that interpreter needs its own matching
shared runtime. Custom installation prefixes or shared-library ABIs require
manual dependency repair.

When the package-manager step fails, setup reports the failing command and its
captured output, so a package conflict is distinguishable from an authorization
failure. Hopper is optional, so setup still applies the approved client
registrations and skill, then reports `needs_human` with the Hopper failure. On
Arch Linux and CachyOS, the unversioned compatibility package `zlib-ng-compat`
may conflict with Hopper's versioned `zlib` dependency. Resolve the package
conflict yourself, install Hopper's official package manually, or use another
provider such as radare2; rerun `r2rea setup` after installing Hopper.

If setup cannot finish releasing its resources, a normally returned structured
result reports `needs_human` and includes `cleanup.reason` with the identified
paths in `cleanup.resources`. A thrown typed failure reports the same retained
paths in `details.resources`, preserving the primary failure separately. Reasons
that do not identify a resource remain explicit without guessing paths from text.
For in-process callers retaining REA's setup host, a successful retry of its close
updates the original failure's cleanup state and removes released resource labels.
Custom `SetupHost` implementations must bind returned or thrown cleanup errors
to their resource owners to provide the same live recovery. An ownerless error
remains an unconfirmed snapshot: `runSetup` does not observe later direct calls
to the caller's port or replace that port's methods.

The supported Linux demo forwards additional launches into its existing
application, even across private displays. REA therefore reserves one Linux
Hopper application per user across cooperating REA processes. A competing
CLI or MCP session receives the owning session ID before Hopper is launched,
for both the same target and a different target. Switch targets through that
MCP session, or close it before starting another session. Closing the owner
releases the reservation and stops REA's owned demo application and private
display; the headless Linux demo does not retain documents after MCP shutdown.
Its helper watches a private lifetime pipe, so an owner crash or SIGKILL also
stops those children, without relying on a reusable PID or a process-name scan.
A later session recovers the dead owner's stale lease after child cleanup;
private runtime files can remain when REA itself was killed. This does not attach to
or claim ownership of manually opened Hopper applications. An application left
running by an older REA version must still be closed before starting a new session.

Stale lease recovery is serialized. If an interrupted recovery leaves its
reservation directory, the diagnostic identifies that exact path. Stop REA
sessions before removing that recovery directory and retrying.

### Launcher paths and troubleshooting

On macOS, REA checks executable Hopper launchers in this order: the canonical
system application, the canonical application installed by `r2rea setup` under
`~/Applications`, then other `Hopper*.app` bundles in `/Applications` and
`~/Applications`. The Homebrew cask location is an optional `r2rea doctor`
diagnostic; to use a Homebrew-installed launcher for CLI/MCP startup, set
`HOPPER_LAUNCHER_PATH` to the path reported by doctor. REA does not run Homebrew
while loading runtime configuration.
Automatic discovery accepts executable regular files, including file symlinks,
and skips directories.
On Linux, it prefers executable `/opt/hopper/bin/Hopper`, then executable
`~/.local/share/rea/hopper/bin/Hopper`, followed by `/opt/hopper-v4/bin/hopper`
and `/usr/bin/hopper`; if none exists, `/opt/hopper/bin/Hopper` remains the
diagnostic fallback. `r2rea doctor` checks only the current platform's candidates, in the
same order; other platforms have no automatic candidates.
`HOPPER_LAUNCHER_PATH` overrides those choices:

```bash
export HOPPER_LAUNCHER_PATH=/absolute/path/to/Hopper
r2rea doctor --provider hopper --json
```

Hopper startup allows 120,000 ms for launch, initial analysis, and authenticated
bridge readiness. For large targets, set `REA_HOPPER_STARTUP_TIMEOUT_MS` to a
decimal integer from 1 to 2,147,483,647 milliseconds in the environment that
starts REA. CLI and MCP use the same setting; invalid values fail configuration
validation. In MCP, `update_analysis_settings` can set
`hopper.startup_timeout_ms` for the next startup attempt without restarting REA;
accepted work keeps its budget and retained cleanup must still complete. An
MCP client's own request timeout must also allow enough time.
`open_binary` validates and selects a target without waiting for native provider
readiness. During Hopper startup, `binary_session.provider_operation_health`
reports `busy` at stage `launch`; `analysis_activity` describes bridge requests
and can remain idle until the socket is ready. Cleanup work reports `busy` at
stage `connection`.

If macOS denies Apple Events, REA reports
`details.launch_rejection.boundary: "apple_events_authorization"` with
`reason: "not_authorized"`,
`responsibility: "client_or_disclaimed_runtime"`,
`settings_pane: "privacy_security_automation"`, and
`entitlement_id: "com.apple.security.automation.apple-events"`,
category `unavailable`, and `retryable: false`. The helper does not identify
the responsible process, so `responsibility` covers both an authorizable client
and a client that disclaims TCC responsibility.
Allow the application that macOS identifies as responsible for REA under
**System Settings → Privacy & Security → Automation**. Some MCP clients, including
Claude Desktop, disclaim responsibility, so macOS attributes the request to the
REA runtime, such as `node`; changing the client's Automation setting cannot
authorize that runtime. In this case start REA from a client macOS can authorize,
such as Claude Code or Terminal. A hardened-runtime application requires the
`com.apple.security.automation.apple-events` entitlement before macOS will
prompt; if the responsible client lacks it, ask its developer to add the
entitlement. Retrying from the same unauthorized client will not succeed until
authorization changes. REA releases
the target reservation when the native helper reports its complete authorization
rejection after literal argument admission. Before application handoff, REA refuses
double quotes, backslashes, or line breaks in the final launcher path or arguments,
with `details.launch_rejection.boundary: "argument_encoding"` and the affected source/index.
Select literal-safe launcher/runtime paths and loader arguments, or another
compatible provider. REA preserves original file names and evidence: a quoted
executable name can still work when its prepared image path is literal-safe;
database paths must themselves be representable. Other failed handoffs
retain ownership until document closure is confirmed. If a timed-out bridge
becomes ready later, `close_binary` connects to that run, authenticates its
identity, and requests document shutdown. Once its listener is ready, the bridge
allows 30 seconds for the first connection and capability validation. After a
connection drops, it allows the same grace period for an authenticated cleanup
reconnect, then releases Hopper's Python execution thread. Initial analysis is
outside this listener grace period, and authenticated native work is not bounded
by it. Expiry does not establish document closure, so REA
retains unconfirmed ownership. Retry close while the bridge remains available.

If a Linux launcher exists but cannot start, inspect its shared libraries:

```bash
ldd /absolute/path/to/Hopper | grep 'not found'
```

Install the missing packages and rerun the scoped check. Linux demo sessions
need Xvfb, Python 3, X11 and XTEST; approved setup installs those dependencies
on supported distributions. Add the curl installer's reported executable
directory, commonly `~/.local/bin`, to your shell `PATH` if needed.

REA starts Hopper when needed. On macOS, complete its demo or license prompt in
the same user session before the first CLI/MCP operation or unattended job. Open
Hopper manually if needed; its launcher can also bring the dialog forward.
If startup reports `Cannot launch Hopper! Connection is invalid.` or waits for
bridge readiness, check Hopper for a pending demo, license, or loader dialog.
Complete the dialog and retry. If REA reports `cleanup_incomplete`, follow the
retained-resource guidance below before reopening the target.

On macOS, Hopper embeds no Python. It runs REA's bridge bootstrap with the
library named by its `PythonPath` user default, or with a framework it finds
itself. Without one, Hopper logs `Cannot execute Python script` or shows `Python
is Unavailable`, and REA reports a startup timeout. `r2rea doctor` reports a
`hopper-python` check on macOS:

- `config_drift`, failing: `PythonPath` names a missing path, or a file that is
  not a complete Mach-O image for this host: its header, load commands or the
  slice for this host are missing or truncated. A freshly launched Hopper 6.6.2
  loaded no Python from such values and did not fall back to another framework;
- `unknown`, failing: `PythonPath` or the file it names cannot be read, the
  launcher is not inside an application bundle, the selected client's
  registration leaves `HOME` or `DEVELOPER_DIR` unresolved, or no compatible
  framework exists under `/Library/Frameworks/Python.framework`,
  `/usr/local/Frameworks/Python.framework` or the active developer directory's
  `Library/Frameworks/Python3.framework`. Doctor starts Hopper through
  LaunchServices, so the slice it needs follows Hopper's own executable: an
  x86_64-only Hopper needs x86_64, and a universal Hopper on Apple silicon runs
  natively unless it is set to open using Rosetta. That choice is not observed,
  so there an x86_64-only image is `unknown`. An x64 REA reads
  `hw.optional.arm64` to tell an Intel Mac from Rosetta; when it cannot, an
  image with only an arm64 slice is `unknown`. An image whose load commands
  exceed the shared 16 MiB Mach-O bound is also `unknown`;
- `unknown`, not failing: `PythonPath` names a compatible image, or it is unset
  and compatible candidates exist. Mach-O structure does not establish that
  Hopper loads Python: it refused a compatible library that is not Python.

Launcher aliases are resolved before the bundle is identified. Hopper's full
search order is not observed, so the interpreter it will load stays `unknown`.
To choose one, quit Hopper and run
`defaults write <Hopper bundle identifier> PythonPath <path to the Python library>`,
then rerun `r2rea doctor --provider hopper`. See
[#7954](https://github.com/trufae/r2rea/issues/7954).

On macOS, Hopper can show an `Executing Python Script...` overlay while the REA
bridge serves an active MCP connection. Long-lived MCP clients can keep that
connection open across agent turns, so the overlay may remain visible after the
analysis calls finish; by itself, it does not establish a stalled startup. REA
does not automatically idle-close a still-connected target. When the
investigation is finished, export an Evidence bundle first if you need to keep
the session ledger, then call `close_binary`; set `snapshot_path` to save a
provider-neutral analysis snapshot as part of closing. A successful close
shuts down the REA bridge and clears its overlay; REA does not control the
macOS Hopper application lifetime.
The Hopper GUI Cancel button's behavior for this bridge has not been verified;
`close_binary` is the supported cleanup path.

Hopper serializes analysis requests. Cancelling a wait can leave provider work
running, which the session reports. Successful decompilation is cached until
a relevant rename or comment changes it.

Analysis and annotation calls stay bound to the active target's native Hopper
document, even when GUI focus changes or other documents have the same display
name. Use `open_binary` to change targets. Byte reads stop at a segment boundary
and return the readable prefix with `complete: false`. File-offset mapping checks
the reverse lookup and original executable bounds; synthetic external-symbol
memory has no original file offset. For FAT Mach-O, offsets refer to the original
container file. Results retain Hopper's image-relative offset, the observed slice
base, and the source executable path.
Loader selection reads the Mach-O container header, including FAT files with a
single architecture. For FAT32 and FAT64 containers, REA validates the
architecture table and selected Mach-O header, prepares a private thin image,
and loads it with Hopper's native Mach-O loader instead of Hopper's implicit
FAT slice choice. Hopper reads the slice that `open_binary` admitted for the
session, the same slice other tools and the session's Evidence name; it does not
rank slices again. For arm64 targets, admission prefers subtype bases 0 (plain
arm64), then 2 (arm64e), then 1 (arm64v8), ignoring capability bits for ranking
while retaining the raw subtype for slice identity. These slices'
function-entry encodings decode under `--aarch64`, ahead of Apple's arm64e.x1
variant (base subtype 12), which is selected only when no preferred subtype is
present. REA checks the entire source's SHA-256 while copying the slice; source
identity and reported offsets still refer to the original container. When
admission cannot choose one slice, open an explicitly extracted thin image; REA
does not guess.
Set `HOPPER_LOADER_ARGS_JSON` in REA's launch environment to a JSON array of
strings to override the derived Hopper loader arguments, for example
`["-l","Mach-O"]`. Empty string elements are preserved; NUL bytes are not
accepted. An omitted setting or empty array uses the derived arguments. `rea
setup` forwards an explicitly selected setting to supported registrations;
restart the MCP server to apply a change. These arguments are Hopper-specific.
FAT64 is distinct from the CPU architecture: FAT32 containers can contain 64-bit
executable images. This preparation avoids the Raw Binary loader dialog observed
with native FAT64 loading on Hopper 6.1.0-demo.
The prepared image and its owned document close together, including on MCP exit;
if document closure is unconfirmed, REA retains the backing image and reports
`cleanup_incomplete` with its path. Ordinary documents retain their existing
MCP-exit behavior.
Startup deadlines report missing bridge readiness and preserve the launcher
outcome; a successful helper exit does not prove that a loader dialog completed.
If an owned provider process exits, request failures preserve its observed exit
code or signal and bounded output in `details.launcher`. An exit can precede
output-stream closure; `output_closed: false` keeps that uncertainty explicit.
Later requests retain the known exit instead of reducing it to socket loss.
An external GUI's helper exit does not establish that the GUI itself exited.
For cursor navigation, string decoding, symbol-name limits, and regex matching,
see [Hopper analysis behavior](../guides/native/native-investigation.md#hopper-analysis-behavior).

Closing or switching a target closes its bound Hopper document, shuts down REA's
bridge and removes its temporary socket directory. The macOS Hopper application
and unrelated documents remain open; the owned Linux demo application stops.
A `cleanup_incomplete`
result identifies resources whose cleanup could not be verified.
REA retains unresolved cleanup ownership and any confirmed shutdown phases.
After addressing the reported failure, retry `close_binary` on the same
connection. Unconfirmed document or process cleanup retains the target/application
lease and prevents another client from launching against that owned resource.
Once document and process closure are confirmed, the lease can be released even
if temporary-file cleanup fails. Another client can then launch, but the owning
client must finish its retained cleanup before starting again.
An unconfirmed external document can be retried while its authenticated bridge
remains available. The same authentication and process-identity capture apply
when the first successful handshake occurs during cleanup after a startup
timeout. REA can confirm closure if that exact authenticated process exits,
including while a shutdown request is in flight. A helper exit alone is
insufficient, and an application that never authenticated has no verified
process identity. If no matching bridge becomes available, inspect and close
the reported document in Hopper before ending the owning REA connection.
`close_binary` preserves Evidence and complete Unknown history in memory on the
same connection. Export the bundle before ending the REA process to resume later;
`reset_investigation(save_path)` checkpoints and explicitly clears those records.
`binary_session.cleanup_pending` remains true while provider cleanup is retained,
and provider health remains visible even with `open: false`; that flag alone
does not establish successful cleanup.

### Hopper in CI

REA's unattended Linux path is validated against Hopper's offered demo mode.
A paid license is not required for that path, and REA does not read, install, or
automate license credentials. Licensed Hopper installations remain supported,
but license activation is an operator-owned prerequisite rather than part of
REA setup.

macOS requires Hopper's first-run UI to be completed in the same user session
that will run REA: choose the demo mode or activate an existing license before
starting an unattended job. Ephemeral macOS runners therefore need a
pre-provisioned user session or a deliberate interactive bootstrap step.

When Hopper cannot start in CI, run
`r2rea doctor --provider hopper --json` in the failing runner.
Structured failures distinguish private-display dependencies, an unsupported
demo dialog or build, process-ownership conflicts, and an early lifecycle exit.
Once launcher authentication succeeds, an absent first-run dialog is reported as
`demo_dialog_absent` rather than a build or publisher rejection. The watcher
waits 10 seconds by default. Set `REA_HOPPER_DEMO_DIALOG_TIMEOUT_MS` in the
environment that starts REA to a positive decimal integer of milliseconds from
1 to 2147483647 when a slower host needs a longer window. An invalid value is
`invalid_dialog_timeout`: the error names that setting, shows the rejected
value and its source, lists the allowed range, and asks you to correct the
setting and restart REA.
If a private-display probe times out or is cancelled and its process cleanup
fails, REA retains that exact probe owner and reports `cleanup_incomplete`.
Session close retries the probe before releasing its cleanup marker; doctor
uses its own retained resource scope for the same retry. A probe timeout whose
process has already been released remains an ordinary startup diagnostic.
Apply the reported remediation rather than exposing the runner's desktop,
copying license secrets into logs, or killing unrelated Hopper processes.

## Agent plugins and marketplaces

REA's npm package is the shared Claude Code and Codex plugin artifact. It
contains `.claude-plugin/plugin.json`, `.codex-plugin/plugin.json`, and the
canonical generated `skills/` tree. Both manifests select `./skills` and run a plain Node bootstrap pinned to
that exact package version. The client must have a supported standalone `node`
on its PATH. Claude expands its documented `CLAUDE_PLUGIN_ROOT` in the script
argument; Codex resolves `cwd: "."` from the installed plugin root before
launching the relative script. The bootstrap verifies the package version and runs its bundled runtime in
the same process, preserving stdio and REA's provider/worker cleanup. It does
not start another package runner or download a different runtime. The existing release skill
generator also pins CLI recovery commands to the same version.

The repository's single-plugin marketplaces are declared in
`.claude-plugin/marketplace.json` and `.agents/plugins/marketplace.json`.
Both select an exact `r2rea` npm version instead of mutable source-checkout
contents. Release Please updates their selectors alongside the plugin manifests.
Claude Code and Codex do not need plugin-only publication or generated skill
files committed to Git. The Cursor Marketplace plugin is the exception in
[Cursor Marketplace](#cursor-marketplace): its skill copy is committed because
that install is a Git checkout.
The qualified release archive contains a runtime-only manifest and
`npm-shrinkwrap.json` plus bundled runtime dependencies, including PTY packages
for each supported OS and CPU; development dependencies and development-only overrides
stay in the source manifest and lockfile. Both clients receive this same archive.

This distribution becomes installable after the first qualified npm release
containing these plugin manifests. Earlier published packages are not changed
by this source proposal. For local source development, run `npm ci && npm run build:cached` to generate
the runtime and packaged skill before loading the repository as a plugin.
A source plugin uses the locally built runtime and generated skill; rebuild after
source changes. Missing builds and mismatched version pins fail with an actionable
error. The authored `.agents/skills/` tree is not the plugin's shipped skill layout.
Windows source workflows that need native controls still require the
[Windows source-checkout build](https://github.com/trufae/r2rea/blob/main/native/windows/README.md#build).

In Claude Code:

```text
/plugin marketplace add trufae/r2rea
/plugin install rea@rea
```

In Codex CLI, add the marketplace and install REA:

```bash
codex plugin marketplace add trufae/r2rea
codex plugin add rea@rea
```

Each release updates both manifest versions and their pinned server version
together, which is when installed copies refresh the bundled skill and move to
the new server. A plugin does not run `r2rea setup`, so provider
configuration still follows the sections above. Use the plugin or a
`r2rea setup` registration for a client, not both, to avoid two `rea` servers.

`r2rea doctor` does not see plugin-owned state. Its client and skill checks read
only the registrations and skill locations that `r2rea setup` manages, so for a
plugin-only install `r2rea doctor --client <id>` and `r2rea doctor --skill` report
`missing` and recommend `r2rea setup`. Do not follow that remediation. Check the
plugin with the client instead (`claude plugin list` and `/mcp` in Claude
Code, `codex plugin list` in Codex, Cursor's plugin settings for a Marketplace
install).

For analysis engines, ask the connected server: have the agent call
`binary_session` and read `result.tool_availability`, which reports what the
server the plugin started can use, with reasons and remediation. See
[MCP contracts](../reference/mcp-contracts.md).

A plugin does not put `rea` on your `PATH`. To check an engine from a
terminal, use the package runner at the version the plugin pins:

<!-- x-release-please-start-version -->

```bash
npx -y r2rea@0.1.2 doctor --provider radare2 --json
```

<!-- x-release-please-end -->

If your installed plugin is older, use the version in its manifest instead.
That report describes the terminal's environment, not the plugin server's.
The server inherits the client's environment, so a setting such as
`REA_R2_COMMAND` that exists only in your terminal does not reach it.

### Cursor Marketplace

Cursor's Marketplace installs this public repository as one plugin. The
install includes both the `r2rea` skill and the `rea` MCP
server. REA does not publish an MCP-only "Add to Cursor" install link, because
that link would register the server without the skill.

The manifest is `.cursor-plugin/plugin.json`. Cursor discovers `mcp.json` at
the repository root and the skill directory named by `skills`. The committed
skill is `.cursor-plugin/skills/r2rea`, a copy of the
authored skill at `.agents/skills/r2rea`.
`node scripts/generate-cursor-plugin-skill.mjs --check` fails when that copy
drifts, including in `npm run docs:check` and package prepack. Marketplace
installs are a Git checkout and do not contain `dist/`. The server entry
therefore runs the published package instead of a local build:

<!-- x-release-please-start-version -->

```json
{
  "mcpServers": {
    "r2rea": {
      "command": "npx",
      "args": ["-y", "r2rea@0.1.2", "mcp"]
    }
  }
}
```

<!-- x-release-please-end -->

Release Please updates that pin with `.cursor-plugin/plugin.json` and
`package.json`. The skill text can describe capabilities newer than the pinned
server until the next release; follow the connected server's tool list. The
same pin is what `r2rea doctor --provider <id>` should use when you inspect an
engine from a terminal, as shown above.

A Marketplace install gives you:

- the `r2rea` skill and its references
- an `rea` MCP server launched with `npx -y r2rea@<pinned version> mcp`
  (Cursor shows it as `plugin-rea-rea`)
- the shared plugin logo at `assets/rea-plugin.png`

It does not install analysis engines, put `rea` on `PATH`, or write
`~/.cursor/mcp.json`. `r2rea setup --client cursor` remains the direct
registration path and still writes that file plus the setup-owned skill. Use
the Marketplace plugin or that registration, not both, so Cursor does not
start two `rea` servers.

Node.js and npm must be available to Cursor. The plugin does not install them.
Restart Cursor after the plugin is listed. If tools stay missing, read the
plugin server's launch error. `r2rea doctor --client cursor` does not see
Marketplace state and can report `missing`; do not run setup to repair a
plugin-only install.

Publishing the listing is a separate maintainer step at
[cursor.com/marketplace/publish](https://cursor.com/marketplace/publish).
This repository change does not submit the plugin.

## MCP Registry

REA is published in the official MCP Registry as `io.github.trufae/r2rea`. Registry
clients can discover the server and install the existing public `r2rea` npm
package; the Registry entry does not introduce a second distribution artifact.

For a client that supports Registry discovery, search for `io.github.trufae/r2rea`
and select the npm package. The published metadata launches the existing stdio
server through `npx` with the `mcp` command.

For supported clients, prefer `r2rea setup`: it records the absolute JavaScript
runtime and entry script of the REA installation performing setup. Client starts
then use that installation directly, keeping the client's working directory
without running npm or Bun package resolution there. Registry clients control
their own package acquisition; Registry metadata cannot name local absolute paths.

For manual stdio configuration, substitute the absolute paths of an existing
installation (use the command shown in a setup dry-run):

```json
{
  "mcpServers": {
    "r2rea": {
      "command": "/absolute/path/to/node",
      "args": ["/absolute/path/to/rea/scripts/rea.mjs", "mcp"]
    }
  }
}
```

Run current setup to migrate recognized older `npx`/`bunx` registrations, with
backups, then restart the client. Unrelated or unidentified registrations remain
untouched. Setup does not prewarm a separate package-runner command.

If setup itself runs from a package-runner cache, the registration depends on
that cache entry and the selected runtime remaining installed. Removing either
makes startup fail; it does not download or resolve another package. Changing
package requests, cache roots, or runtimes selects a different installation. Doctor
reports a registration of another installation as owned but stale, and setup
refreshes it with a backup, when its script still resolves to the CLI script that
an installed `node_modules/r2rea/package.json` names. When npm has removed
the npx cache entry that `npx r2rea setup` saved, doctor reports the
registration as owned but stale, and `npx r2rea@latest setup` replaces it
with a backup. Other removed installations leave ownership unknown: restore the
same installation first or manually remove the confirmed REA registration before
running setup again. A global installation provides a more durable path.

## Package runners and global installation

Package runners can read project configuration. Acquire REA from a trusted
working directory outside the target project and any REA source checkout, and
pass absolute target paths to analysis commands. To run REA from its checkout,
use the [source checkout instructions](#run-rea-from-a-checkout).
REA cannot validate package acquisition that happens before its entrypoint starts.
To request the latest release explicitly, use:

```bash
npx r2rea@latest setup
```

REA runs the version npm selects. To update older agent registrations, run the
latest-version command and review its setup plan. For unattended package
downloads, add `--yes` before the package name; this does not approve REA's
setup changes.

For an intentional rollback, make the package request explicit:

```bash
npm exec --yes --package=r2rea@2.4.0 -- r2rea setup
```

Setup binds persistent MCP registrations to the installation that performed setup.
Running current setup later migrates recognized legacy package-runner registrations
through the normal reviewed setup transaction.

With Bun, `bunx r2rea setup` (or `bunx r2rea@latest setup`) is the
equivalent acquisition entry point. Managed registrations use the selected Bun
executable and REA entry script directly. Windows registrations likewise use
absolute runtime and script paths, without a package-runner command shim.

r2rea accepts Node.js 22.15 or later. It uses the npm already paired with that runtime and never upgrades Node.js, npm, or Homebrew.

When REA runs on Bun, the `r2rea doctor` `node` check reports the Bun version and
the Node.js compatibility version Bun declares, and passes when that
compatibility version is in the supported range. Bun does not enforce the V8
heap flags REA gives its owned helper processes, so Evidence that reports those
limits on Node.js records them as unavailable under Bun. On Windows, the owned
Job Object of each JavaScript helper (source analyzer, source-map codec and HAR
decoder) instead limits its committed memory to that helper's heap budget plus
a 512 MiB reserve for Bun itself, and Evidence reports that limit. This needs
the matching bundled Windows native artifact; an artifact without the control
refuses to start the helper rather than running it unlimited. CI tests Node.js
only.

Running `npm install r2rea` without `--global` installs the executable only
in the current project's `node_modules/.bin`; it does not make `rea` available
on the shell `PATH`. Use the setup command above for the guided setup
journey, `npx -y r2rea@latest` for unattended one-off commands, or install globally
with `npm install --global r2rea` for a shell-visible `rea` command.

For many concurrent agent sessions, run setup directly from a global installation
to avoid keeping a separate npm launcher process for each MCP connection:

```bash
npm install --global r2rea
r2rea setup
```

Review the plan, approve the selected client changes, then restart those clients.
This registers the installed entrypoint directly; installing the global package
alone does not replace existing `npx` registrations. Each client still has its own
REA process and analysis state. Direct registrations follow the installed CLI;
use `r2rea update` to update it. Running setup through `npx` again selects the
installation that executes setup, potentially in npm's temporary package cache;
retain that cache entry for as long as the registration uses it.

### npm workspace errors before REA starts

An `npx` launch can inspect the caller's npm project before executing REA. For
example, a direct dependency whose override conflicts with its declared spec
can cause npm's `EOVERRIDE`, even when the requested REA package is already
cached. This is a package-runner failure: REA has not started and cannot return
an MCP error. [#3690](https://github.com/trufae/r2rea/issues/3690) reproduced it
outside OpenCode as well as through that client's workspace-default launch.

Use the direct global-installation setup flow above to replace the affected
package-runner registration, then restart the client. If REA is already installed
globally, run that installed `r2rea setup --client <client-id> --dry-run`, review
the direct launcher in the plan, and apply the approved scope. Installing a
global copy alone does not change an existing registration. Keep the client's
working directory: changing it to bypass npm inspection can change the meaning
of relative target paths. A direct REA entrypoint preserves that directory
without asking npm to resolve the workspace's dependency graph.

### Global installation wrapper

The optional curl wrapper installs only the global npm package. Review an
installer from a release tag before running it. This example uses 6.10.1.
Replace the version to install a different release.

```bash
rea_version=6.10.1
curl -fsSL "https://raw.githubusercontent.com/trufae/r2rea/${rea_version}/install.sh" -o rea-install.sh &&
  less rea-install.sh &&
  bash rea-install.sh --version "$rea_version"
```

The tag selects the script revision. `--version` selects the npm package
version. These commands do not verify a signature on the downloaded script. The
script prints the version, runtime, npm command, and destination before
installing. When a controlling terminal exists, it starts `r2rea setup`. Otherwise,
it prints the command to run later.

The default-branch URL tracks `main` and is not a pinned release. Use it only
when that moving script is intentional:

```bash
curl -fsSL https://raw.githubusercontent.com/trufae/r2rea/main/install.sh |
  bash -s -- --dry-run
```

Supported options are `--version <semver>`, `--dry-run`, `--no-setup`, `--no-prompt`, and `--verbose`. Neither `--no-prompt` nor a non-interactive shell grants permission to install external dependencies.

Hopper setup distinguishes a confirmed occupied destination from a failed
destination inspection. It also reports local archive staging and installed
launcher inspection failures separately from download failure or launcher
absence. Follow the reported operation, path, and available filesystem code; an
unresolved inspection does not establish that a destination exists or a launcher
is missing.
