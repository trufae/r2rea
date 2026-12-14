import type { FirmwareOperation } from "../../domain/firmware/firmwareAnalysis.js";

/** Derive public support facts from one audited, stable release number. */
const defineToolRequirement = (release: {
  readonly name: string;
  readonly commandEnvironment: string;
  readonly version: readonly [number, number, number];
  readonly revision: string;
  readonly repository: string;
}) => {
  const [major, minor, patch] = release.version;
  const version = `${major}.${minor}.${patch}`;
  const line = `${major}.${minor}.x`;
  return {
    ...release,
    version,
    major,
    minor,
    line,
    requirement: `${release.name} ${line} (verified with ${version})`,
  } as const;
};

/** Audited report compatibility; installed tool identity is observed separately. */
export const FIRMWARE_TOOL_REQUIREMENTS = {
  unblob: defineToolRequirement({
    name: "Unblob",
    commandEnvironment: "REA_UNBLOB_COMMAND",
    version: [26, 6, 4],
    revision: "1fcc7a0a584a70a96c31f5a276c20944d199a089",
    repository: "https://github.com/onekey-sec/unblob",
  }),
} as const;

/** Caller-supplied firmware engine selected by the operation. */
export type FirmwareEngineName = keyof typeof FIRMWARE_TOOL_REQUIREMENTS;

/** The engine required by each existing firmware operation, shared by discovery and execution. */
export const FIRMWARE_OPERATION_ENGINES = {
  extract_firmware: "unblob",
} as const satisfies Readonly<Record<FirmwareOperation, FirmwareEngineName>>;
