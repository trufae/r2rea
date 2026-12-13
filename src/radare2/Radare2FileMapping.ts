import { z } from "zod";
import { MAX_READ_BYTES_LENGTH } from "../domain/native/nativeByteRead.js";
import { AnalysisInputError } from "../domain/analysisErrorCore.js";
import { err } from "../domain/result.js";
import type { Radare2NativeQuery } from "./Radare2NativeQuery.js";
import type { JsonValue } from "../domain/jsonValue.js";
const address = z.number().int().nonnegative();
const fileInfo = z.object({ core: z.object({ fd: address, size: address }) });
const maps = z.array(
  z.object({ fd: address, from: address, to: address, delta: address }),
);

/** Match only a unique, file-backed map. radare2 pads unmapped reads,
 * so determine coverage before requesting any bytes. */
export const readRadare2Mapping = async (
  query: Pick<Radare2NativeQuery, "read" | "answer" | "malformed">,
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
  const info = await query.read("ij");
  if (!info.ok) return info;
  const file = fileInfo.safeParse(info.value.parsed);
  if (!file.success) return query.malformed("ij");
  const { fd, size } = file.data.core;
  const raw = await query.read("omj");
  if (!raw.ok) return raw;
  const ranges = maps.safeParse(raw.value.parsed);
  if (!ranges.success) return query.malformed("omj");
  const start = BigInt(at);
  const hits = ranges.data.filter(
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
