/**
 * Selectable tool-family ids in catalog order.
 *
 * Kept separate from the contract definitions so startup configuration can
 * validate `REA_MCP_TOOL_FAMILIES` without loading the canonical schema graph
 * that the deferred MCP runtime deliberately avoids.
 */
export const TOOL_FAMILY_IDS = [
  "direct",
  "enhanced",
  "native",
  "artifact",
  "managed",
  "firmware",
  "uefi",
  "android",
  "pcap",
  "flutter",
  "frida",
  "apktool",
  "jeb",
  "adb",
  "browser",
  "electron",
  "javascript-runtime",
  "application",
  "session",
] as const;

export type ToolFamilyId = (typeof TOOL_FAMILY_IDS)[number];

/** Families with public operations in this distribution. */
export const R2REA_TOOL_FAMILY_IDS = [
  "direct",
  "enhanced",
  "native",
  "artifact",
  "adb",
  "apktool",
  "application",
  "session",
] as const satisfies readonly ToolFamilyId[];

/** Whether a parsed selection value names a published tool family. */
export const isToolFamilyId = (value: string): value is ToolFamilyId =>
  (R2REA_TOOL_FAMILY_IDS as readonly string[]).includes(value);

/** An absent selection advertises every tool. A selected scope admits known families only. */
export const isToolFamilyAdvertised = (
  selection: ReadonlySet<string> | undefined,
  family: ToolFamilyId | undefined,
): boolean =>
  selection === undefined || (family !== undefined && selection.has(family));

/**
 * Invoke one registrar per published family, in {@link R2REA_TOOL_FAMILY_IDS} order.
 * Both CLI and MCP pass a complete map; a new id fails those call sites.
 * This module stays free of contract schemas so CLI startup can walk the list
 * without loading every tool definition.
 */
export const registerToolFamilies = (registrars: {
  readonly [Id in (typeof R2REA_TOOL_FAMILY_IDS)[number]]: () => void;
}): void => {
  for (const id of R2REA_TOOL_FAMILY_IDS) registrars[id]();
};
