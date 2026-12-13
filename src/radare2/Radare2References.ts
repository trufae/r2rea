import { z } from "zod";
import type { Radare2NativeQuery } from "./Radare2NativeQuery.js";
import { ok } from "../domain/result.js";

const address = z.number().int().nonnegative();
const incoming = z.array(
  z.object({ from: address, type: z.string(), fcn_addr: address.optional() }),
);
const outgoing = z.array(
  z.object({ type: z.string(), at: address, ref: address }),
);
const hex = (n: number) => "0x" + n.toString(16);

export const procedureIdentity = (at: string, name: string) => ({
  address: at,
  name,
  classification: null,
  symbol: null,
  body: {
    available: false,
    reason:
      "The radare2 function inventory reports size without complete body ranges.",
  } as const,
});

export const referenceLimits = [
  "Incoming references cover the exact entry. Outgoing references cover the analyzed function. Other edges and unresolved calls can be missing.",
  "The raw radare2 reference types are preserved in source Evidence. They do not establish all reference attributes.",
];

export async function readRadare2References(
  query: Pick<Radare2NativeQuery, "read" | "malformed">,
  at: string,
  direction: "incoming" | "outgoing",
  names: ReadonlyMap<string, string>,
) {
  const command = direction === "incoming" ? "axtj" : "axffj";
  const output = await query.read(command + " @ " + at);
  if (!output.ok) return output;
  const calls = new Set<string>();
  const identify = (address: string | undefined) => {
    const name = address === undefined ? undefined : names.get(address);
    return name && address ? procedureIdentity(address, name) : null;
  };
  const entry = identify(at);
  const kind = {
    available: false,
    reason: "Partial radare2 reference type only.",
  } as const;
  if (direction === "incoming") {
    const refs = incoming.safeParse(output.value.parsed);
    if (!refs.success) return query.malformed(command);
    const edges = refs.data.map((ref) => {
      const owner = ref.fcn_addr === undefined ? undefined : hex(ref.fcn_addr);
      if (ref.type === "CALL" && owner !== undefined) calls.add(owner);
      return {
        source_address: hex(ref.from),
        target_address: at,
        source_procedure: identify(owner),
        target_procedure: entry,
        kind,
      };
    });
    return ok({ edges, calls: [...calls] });
  }
  const refs = outgoing.safeParse(output.value.parsed);
  if (!refs.success) return query.malformed(command);
  const edges = refs.data.map((ref) => {
    const target = hex(ref.ref);
    if (ref.type === "CALL") calls.add(target);
    return {
      source_address: hex(ref.at),
      target_address: target,
      source_procedure: entry,
      target_procedure: identify(target),
      kind,
    };
  });
  return ok({ edges, calls: [...calls] });
}
