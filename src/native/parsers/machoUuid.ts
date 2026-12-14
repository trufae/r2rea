import type { BinaryMachoProjection } from "../MachoBinaryProjection.js";

const MACHO_UUID = /^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/iu;

type UuidObservation =
  | { readonly kind: "absent" }
  | { readonly kind: "valid"; readonly value: string }
  | { readonly kind: "invalid" | "conflict"; readonly reason: string };

/** Compare the UUID of the selected rabin2 slice to its binary load commands. */
export const reconcileMachoUuid = (
  commands: BinaryMachoProjection["commands"],
  uuid: string | undefined,
): {
  readonly value: string | null;
  readonly limitations: readonly string[];
} => {
  const local = loadCommandUuid(commands);
  if (local.kind === "conflict" || local.kind === "invalid")
    return { value: null, limitations: [local.reason] };
  if (uuid === undefined)
    return {
      value: local.kind === "valid" ? local.value : null,
      limitations: [],
    };
  const observed = uuid
    .toUpperCase()
    .replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/u, "$1-$2-$3-$4-$5");
  if (local.kind === "valid" && observed !== local.value.toUpperCase())
    return {
      value: null,
      limitations: [
        `rabin2 UUID ${observed} conflicts with LC_UUID ${local.value}. The image UUID is unknown.`,
      ],
    };
  return { value: observed, limitations: [] };
};

const loadCommandUuid = (
  commands: BinaryMachoProjection["commands"],
): UuidObservation => {
  const loadCommands = commands.filter(({ kind }) => kind === "LC_UUID");
  if (loadCommands.length === 0) return { kind: "absent" };
  if (loadCommands.length > 1) {
    const observed = loadCommands
      .map(({ fields }) => fields.uuid)
      .filter(
        (value): value is string =>
          typeof value === "string" && MACHO_UUID.test(value),
      );
    const distinct = new Set(observed.map((value) => value.toLowerCase()));
    return {
      kind: distinct.size > 1 ? "conflict" : "invalid",
      reason:
        distinct.size > 1
          ? `binary load commands returned conflicting LC_UUID values ${observed.map((value) => JSON.stringify(value)).join(" and ")}`
          : `binary load commands returned ${String(loadCommands.length)} LC_UUID commands`,
    };
  }
  const value = loadCommands[0]?.fields.uuid;
  return typeof value === "string" && MACHO_UUID.test(value)
    ? { kind: "valid", value }
    : {
        kind: "invalid",
        reason: `binary load commands LC_UUID contains malformed UUID ${JSON.stringify(value ?? null)}`,
      };
};
