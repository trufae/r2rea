import { projectRadare2JsonOutput } from "./radare2CommandOutput.js";
import { z } from "zod";
import type { Radare2NativeQuery } from "./Radare2NativeQuery.js";
import { mappedOffset, readRadare2Image } from "./Radare2FileMapping.js";
import {
  nativeInstructionSchema,
  nativeCallTargetsSchema,
} from "../domain/native/nativeInstruction.js";

const address = z.int().nonnegative();
const decoded = z.tuple([
  z.object({
    addr: address,
    size: z.int().positive(),
    bytes: z.string().regex(/^(?:[0-9a-f]{2})+$/u),
    mnemonic: z.string().min(1),
    opcode: z.string().min(1),
    type: z.string().min(1),
    jump: address.optional(),
  }),
]);
const limitations = [
  "Decoded at the requested address. This does not establish an instruction boundary or reachability.",
  "Only direct branch destinations from aoj are reported. Procedure attribution, operand details and incoming references were not collected.",
];

export const inspectRadare2Instruction = async (
  query: Pick<Radare2NativeQuery, "answer" | "malformed" | "read">,
  at: string,
  operation: "inspect_native_instruction" | "resolve_native_call_targets",
) => {
  const image = await readRadare2Image(query);
  if (!image.ok) return image;
  const {
    core: { fd, size },
    maps,
    bin,
  } = image.value;
  const start = mappedOffset(maps, fd, size, at, 1, operation);
  if (!start.ok) return start;
  const raw = await query.read("aoj 1 @ " + at);
  if (!raw.ok) return raw;
  // Older engines encode negative stackptr values as unsigned 64-bit
  // numbers. Keep the unaltered raw Evidence and accept only the safe integer
  // fields selected by the instruction schema, discarding unconsumed values.
  const parsed = decoded.safeParse(
    raw.value.parsed ?? projectRadare2JsonOutput(raw.value.output)?.parsed,
  );
  if (!parsed.success) return query.malformed("aoj");
  const [op] = parsed.data;
  if (
    BigInt(op.addr) !== BigInt(at) ||
    op.bytes.length !== 2 * op.size ||
    ["ill", "invalid", "unk"].includes(op.type)
  )
    return query.malformed("aoj");
  const extent = mappedOffset(maps, fd, size, at, op.size, operation);
  if (!extent.ok) return extent;
  const call = op.type.endsWith("call");
  const jump = op.type.endsWith("jmp");
  const computed =
    (call || jump) && !["call", "ccall", "jmp", "cjmp"].includes(op.type);
  const target =
    (call || jump) && !computed && op.jump !== undefined
      ? "0x" + op.jump.toString(16)
      : undefined;
  const references =
    target === undefined
      ? []
      : [
          {
            source_address: at,
            target_address: target,
            type: op.type,
            call,
            jump,
            computed: false,
            indirect: false,
            operand_index: -1,
            provenance: "radare2 aoj jump",
          },
        ];
  if (operation === "resolve_native_call_targets") {
    const value = nativeCallTargetsSchema.safeParse({
      call_site: at,
      procedure: null,
      mechanism: !call ? "unavailable" : computed ? "computed" : "direct",
      status: !call
        ? "not-call"
        : target === undefined
          ? "unresolved"
          : "direct",
      targets:
        !call || target === undefined
          ? []
          : [
              {
                address: target,
                procedure: null,
                status: "direct",
                basis: "provider-reference",
                references,
              },
            ],
      limitations,
    });
    return value.success
      ? query.answer(value.data, limitations)
      : query.malformed("aoj");
  }
  const value = nativeInstructionSchema.safeParse({
    address: at,
    status: "decoded",
    procedure: null,
    architecture: bin.arch,
    mode: String(bin.bits),
    bytes: op.bytes,
    length: op.size,
    mnemonic: op.mnemonic,
    raw_disassembly: op.opcode,
    operands: [],
    references,
    flow: {
      kind: call
        ? "call"
        : jump
          ? "jump"
          : op.type.endsWith("ret")
            ? "return"
            : "unavailable",
      conditional: ["cjmp", "ccall", "cret", "ucjmp", "uccall"].includes(
        op.type,
      ),
      computed,
      direct_destinations: target === undefined ? [] : [target],
      classification_evidence: [{ source: "radare2 aoj type", value: op.type }],
    },
    limitations,
  });
  return value.success
    ? query.answer(value.data, limitations)
    : query.malformed("aoj");
};
