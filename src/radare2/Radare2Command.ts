import type { CommandRejection } from "../domain/commandObservation.js";
import { absoluteCallerPath } from "../filesystem/callerPath.js";
import type {
  Radare2Input,
  ProviderToolIdentification,
  ProviderVersionProbe,
} from "../domain/reverseEngineering.js";

export const RADARE2_PROVIDER_IDENTITY = {
  id: "radare2",
  name: "Radare2",
  version: null,
} as const;

const VERSION_BANNER =
  /^(?<tool>[A-Za-z][\w.+-]*) (?<version>\d[\w.+-]*)(?: [^\s@]+)* @ [A-Za-z0-9]+-[A-Za-z0-9]+[-_]\d+(?:, .*)?$/u;

/**
 * Read the `-v` banner of the executable that REA_R2_COMMAND selected.
 * Record a mismatched executable and the resulting uncertainty.
 */
export const identifyRadare2Tool = (
  banner: string,
): ProviderToolIdentification | undefined => {
  const match = VERSION_BANNER.exec(banner);
  const tool = match?.groups?.tool;
  const version = match?.groups?.version;
  if (tool === undefined || version === undefined) return undefined;
  if (tool === "radare2")
    return {
      identity: { ...RADARE2_PROVIDER_IDENTITY, version },
      limitations: [],
    };
  return {
    identity: { id: RADARE2_PROVIDER_IDENTITY.id, name: tool, version },
    limitations: [
      `REA_R2_COMMAND selected ${tool} ${version}, not Radare2. The output follows ${tool}'s command semantics, which REA has not verified.`,
    ],
  };
};

/** Identify the selected tool; the service probes before every command. */
export const RADARE2_VERSION_PROBE: ProviderVersionProbe = {
  arguments: ["-v"],
  identify: identifyRadare2Tool,
  assumedIdentity:
    "No -v banner identified the tool that REA_R2_COMMAND selected; the provider name Radare2 is assumed from that setting, not observed.",
};

/** How a caller repairs the configured radare2 command. */
export const RADARE2_COMMAND_REPAIR = {
  provider: "radare2",
  setting: "REA_R2_COMMAND",
  remediationAction:
    "Set REA_R2_COMMAND to an installed executable radare2 command, or make that command available on PATH. Check execute permission on the command and search permission on its parent directories before retrying.",
} as const;

/** Build a one-shot radare2 command while retaining plugin availability. */
export const radare2Command = (
  input: Radare2Input,
  member?: "AndroidManifest.xml",
): readonly string[] => [
  "-N",
  "-q",
  "-e",
  "scr.color=0",
  "-e",
  "scr.utf8=0",
  ...(input.asm_arch === undefined ? [] : ["-a", input.asm_arch]),
  ...(input.asm_bits === undefined ? [] : ["-b", String(input.asm_bits)]),
  ...(input.asm_cpu === undefined ? [] : ["-e", "asm.cpu=" + input.asm_cpu]),
  ...(input.base_address === undefined ? [] : ["-n", "-m", input.base_address]),
  "-c",
  input.command,
  member === undefined
    ? absoluteCallerPath(input.path)
    : `zip://${absoluteCallerPath(input.path)}//${member}`,
];

const rejectedLines = new Set([
  "ERROR: Unknown subcommand",
  "ERROR: XML plist parse error",
  "ERROR: bplist parse error",
  "ERROR: Malformed object: did you supply enough data? try to change the block size (see b?)",
  "ERROR: Missing plugin. Run: r2pm -ci r2yara",
  "ERROR: Cannot allocate magic search window",
  "ERROR: Invalid path",
  "ERROR: Invalid base64 filename",
  "ERROR: Cannot open filesystem member",
  "ERROR: Cannot read filesystem member",
  "ERROR: Member offset exceeds file size",
  "ERROR: Member offset exceeds recoverable prefix",
  "ERROR: Cannot open a recoverable file entry",
  "ERROR: Cannot open file",
  "ERROR: Invalid mountpoint or disk offset",
  "ERROR: Invalid physical range for filesystem zoom",
  "ERROR: No filesystem mount selected (see m and fs.cwd)",
  "ERROR: No filesystems mounted",
  "ERROR: Cannot reopen filesystem version",
  "ERROR: An ext2/ext3/ext4 mountpoint is required",
  "ERROR: Filesystem range enumeration: unsupported",
  "ERROR: Cannot read the filesystem journal",
  "ERROR: Cannot establish the requested committed journal transaction",
  "ERROR: Invalid pd subcommand",
]);
const rejectedPrefixes = [
  "ERROR: Failed to open the archive ",
  "ERROR: Cannot open 'zip://",
  "ERROR: failed r_magic_load (",
  "ERROR: Cannot read magic search range at 0x",
  "ERROR: prgj: ",
  "ERROR: Cannot open filesystem version at index ",
  "ERROR: Cannot enumerate fs.",
  "ERROR: Unknown filesystem search mode: fs.",
];

/** An invalid subcommand can still leave radare2 with a zero exit status.
 * The diagnostic alone cannot identify the rejected input. */
export const radare2CommandRejection = (
  stderr: string,
): CommandRejection | undefined => {
  const line = stderr
    .split(/\r?\n/u)
    .find(
      (text) =>
        rejectedLines.has(text) ||
        rejectedPrefixes.some((prefix) => text.startsWith(prefix)) ||
        /^ERROR: Invalid `[^`]+` subcommand, try `[^`]+\?`$/u.test(text),
    );
  if (line === undefined) return undefined;
  return {
    refusal: { reason: "invalid_statement", command: null, line },
    limitation:
      "Radare2 reported a command failure. Check stderr and the command help before relying on the output.",
  };
};

/** What REA cannot attest about command outcomes and plugin-visible inputs. */
export const radare2CommandLimitations = (
  input: Radare2Input,
): readonly string[] => [
  "Radare2 commands and retained plugins may read files or access network resources outside the selected artifact; those external inputs are not bound to Evidence.",
  "A completed process can still report errors. Check stderr before interpreting empty output.",
  ...(input.asm_arch || input.asm_bits || input.asm_cpu
    ? [
        "Decoder options record the requested values. Check radare2 diagnostics to confirm the installed plugin supports them.",
      ]
    : []),
  ...(input.base_address === undefined
    ? []
    : [
        "Raw mapping bypasses format loaders. Use omj to verify the effective map.",
      ]),
];
