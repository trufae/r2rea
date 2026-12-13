import { z } from "zod";
import { MAX_READ_BYTES_LENGTH } from "../domain/native/nativeByteRead.js";
import { AnalysisInputError } from "../domain/analysisErrorCore.js";
import { err, ok } from "../domain/result.js";
import type { Radare2NativeQuery } from "./Radare2NativeQuery.js";
import type { JsonValue } from "../domain/jsonValue.js";
const address = z.number().int().nonnegative();
type Query = Pick<Radare2NativeQuery, "read" | "answer" | "malformed">;
const fileInfo = z.object({
  core: z.object({ fd: address, size: address }),
  bin: z.object({
    arch: z.string().min(1),
    bits: z.int().positive(),
    baddr: address,
    bintype: z.string().min(1),
    compiler: z.string().optional(),
    endian: z.string().optional(),
  }),
});
const maps = z.array(
  z.object({
    fd: address,
    from: address,
    to: address,
    delta: address,
    name: z.string().optional(),
    perm: z.string(),
  }),
);

export const readRadare2Image = async (query: Query) => {
  const info = await query.read("ij");
  if (!info.ok) return info;
  const file = fileInfo.safeParse(info.value.parsed);
  if (!file.success) return query.malformed("ij");
  const raw = await query.read("omj");
  if (!raw.ok) return raw;
  const ranges = maps.safeParse(raw.value.parsed);
  if (!ranges.success) return query.malformed("omj");

  if (
    ranges.data.some(
      (map) =>
        map.to < map.from || !Number.isSafeInteger(map.to - map.from + 1),
    )
  )
    return query.malformed("omj");
  return ok({ ...file.data, maps: ranges.data });
};

export const inspectRadare2Image = async (query: Query) => {
  const image = await readRadare2Image(query);
  if (!image.ok) return image;
  const { bin, maps, core } = image.value;
  const ordered = [...maps].sort((a, b) => a.from - b.from);
  if (ordered.some((map, i) => i > 0 && map.from <= ordered[i - 1]!.to))
    return err(
      new AnalysisInputError("inspect_native_load_image", {
        userMessage:
          "This image has overlapping virtual maps. Inspect omj for their priority and extents.",
      }),
    );
  const raw = await query.read("iej");
  if (!raw.ok) return raw;
  const entries = z
    .array(z.object({ vaddr: address }))
    .safeParse(raw.value.parsed);
  if (!entries.success) return query.malformed("iej");
  const hex = (n: number) => "0x" + n.toString(16);
  return query.answer(
    {
      executable_format: bin.bintype,
      language_id: [bin.arch, bin.bits, bin.endian].filter(Boolean).join(":"),
      compiler_spec_id: bin.compiler || "unknown",
      image_base: hex(bin.baddr),
      default_address_space: "virtual",
      source_files: [],
      mappings: maps
        .filter(
          (m) => m.fd === core.fd && m.delta <= core.size - (m.to - m.from + 1),
        )
        .map((m) => ({
          block: m.name ?? "unnamed",
          start: hex(m.from),
          end: hex(m.to),
          address_space: "virtual",
          initialized: true,
          loaded: true,
          overlay: false,
          readable: m.perm.includes("r"),
          writable: m.perm.includes("w"),
          executable: m.perm.includes("x"),
          length: m.to - m.from + 1,
          source_file_index: null,
          file_offset: m.delta,
          sha256: null,
        })),
      relocations: [],
      entry_points: entries.data.map((e) => hex(e.vaddr)),
      entry_context: [],
    },
    [
      "Only maps backed entirely by the main file are included. Addresses refer to the radare2 virtual image. Relocations, hashes and entry register state were not inspected.",
    ],
  );
};

/** File bytes may be mapped more than once or hidden by a virtual overlay.
 * Require one candidate and the same unambiguous mapping in both directions. */
export const resolveRadare2FileOffset = async (
  query: Query,
  offset: bigint,
) => {
  const operation = "procedure_pseudo_code";
  const image = await readRadare2Image(query);
  if (!image.ok) return image;
  const {
    core: { fd, size },
    maps,
  } = image.value;
  const matches = maps.filter((map) => {
    const relative = offset - BigInt(map.delta);
    return (
      map.fd === fd && relative >= 0n && relative <= BigInt(map.to - map.from)
    );
  });
  const match = matches.length === 1 ? matches[0] : undefined;
  if (!match || offset >= BigInt(size))
    return err(
      new AnalysisInputError(operation, {
        userMessage:
          "The file offset has no unique address in the selected image. Use a function entry address from list_procedures.",
      }),
    );
  const at =
    "0x" + (BigInt(match.from) + offset - BigInt(match.delta)).toString(16);
  const mapped = mappedOffset(maps, fd, size, at, 1, operation);
  return mapped.ok ? ok(at) : mapped;
};

/** Match only a unique, file-backed map. radare2 pads unmapped reads,
 * so determine coverage before requesting any bytes. */
export const readRadare2Mapping = async (
  query: Query,
  operation: "read_bytes" | "address_to_file_offset",
  at: string,
  length: JsonValue | undefined,
) => {
  const sizeRequest = z
    .int()
    .positive()
    .max(MAX_READ_BYTES_LENGTH)
    .safeParse(operation === "read_bytes" ? (length ?? 256) : 1);
  if (!sizeRequest.success) return err(new AnalysisInputError(operation));
  const requested = sizeRequest.data;
  const image = await readRadare2Image(query);
  if (!image.ok) return image;
  const {
    core: { fd, size },
    maps: ranges,
  } = image.value;
  const location = mappedOffset(ranges, fd, size, at, requested, operation);
  if (!location.ok) return location;
  const offset = location.value;
  if (operation === "address_to_file_offset")
    return query.answer({ address: at, file_offset: Number(offset) });
  const bytes = await query.read("p8 " + String(requested) + " @ " + at);
  if (!bytes.ok) return bytes;
  const text = bytes.value.output.trim();
  if (text.length !== requested * 2 || !/^[0-9a-f]+$/u.test(text))
    return query.malformed("p8");
  return query.answer(
    {
      address: at,
      requested_bytes: requested,
      returned_bytes: requested,
      bytes_hex: text,
      complete: true,
    },
    [
      "Reports bytes in the radare2 virtual map. Loader transformations may differ from raw file bytes.",
    ],
  );
};

export const mappedOffset = (
  ranges: z.infer<typeof maps>,
  fd: number,
  size: number,
  at: string,
  requested: number,
  operation: string,
) => {
  const start = BigInt(at);
  const hits = ranges.filter(
    (map) =>
      BigInt(map.from) < start + BigInt(requested) && BigInt(map.to) >= start,
  );
  const map = hits.length === 1 ? hits[0] : undefined;
  if (
    !map ||
    map.fd !== fd ||
    BigInt(map.from) > start ||
    BigInt(map.to) < start + BigInt(requested) - 1n
  )
    return err(
      new AnalysisInputError(operation, {
        userMessage:
          "Select a range inside one unambiguous file-backed radare2 map. Use omj to inspect available maps.",
      }),
    );
  const offset = BigInt(map.delta) + start - BigInt(map.from);
  if (offset + BigInt(requested) > BigInt(size))
    return err(
      new AnalysisInputError(operation, {
        userMessage: "The requested range extends past the selected file.",
      }),
    );
  return ok(offset);
};
