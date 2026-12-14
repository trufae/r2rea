import { createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { buildManagedPeFixture } from "./fixtures/managed/pe.mjs";

/** Keep optional C# output separate from mandatory CIL observations. */
export async function verifyManaged({ commands, cli, workspace, environment }) {
  const path = join(workspace, "managed-fixture.dll");
  // Tiny method header followed by ret. The assembly is only read as data.
  const bytes = buildManagedPeFixture({ ilBody: Buffer.from([0x06, 0x2a]) });
  await writeFile(path, bytes);
  const digest = createHash("sha256").update(bytes).digest("hex");
  const inspect = async (...selection) => {
    const evidence = JSON.parse(
      await commands.run(
        cli,
        ["inspect-with-radare2", path, ...selection, "--json"],
        environment,
      ),
    );
    const result = evidence.normalized_result;
    if (
      evidence.provider?.id !== "radare2" ||
      evidence.subject?.identity?.sha256 !== digest ||
      result?.exit_code !== 0 ||
      result.output_truncated !== false
    )
      throw new Error("Missing or incomplete managed assembly observation");
    return result.stdout;
  };
  const classes = JSON.parse(await inspect("classes"));
  const method = classes
    .find((c) => c.classname === "Fixture.Program")
    ?.methods?.find((m) => m.name === "Main");
  if (method?.lang !== "cil" || !Number.isSafeInteger(method.addr))
    throw new Error("Missing managed method or address");
  const address = "0x" + method.addr.toString(16);
  const body = JSON.parse(await inspect("disassemble", "--symbol", address));
  if (
    body.addr !== method.addr ||
    body.ops?.length !== 1 ||
    body.ops[0].opcode !== "ret"
  )
    throw new Error("Unexpected CIL instructions for Main");
  const doctor = JSON.parse(
    (
      await commands.runWithStatus(
        cli,
        ["doctor", "--provider", "radare2", "--json"],
        environment,
      )
    ).stdout,
  );
  const plugins = doctor.providerInspections
    ?.find((p) => p.id === "radare2")
    ?.checks?.find((c) => c.name === "plugins")?.details?.plugins;
  if (!plugins?.some((p) => p.name === "pdq" && p.status === "loaded"))
    return { path, csharp: "pdq unavailable" };
  const source = await inspect("csharp_method", "--address", address);
  if (!/\bvoid\s+Main\s*\(\s*\)/u.test(source) || !/\breturn\s*;/u.test(source))
    throw new Error("Unexpected pdq reconstruction for Main");
  return { path, csharp: "verified" };
}
