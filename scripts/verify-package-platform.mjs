/** Inspect the running Node executable as a local file on every platform. */
export async function verifyPackagePlatform({ commands, cli, environment }) {
  const observation = JSON.parse(
    await commands.run(
      cli,
      ["inspect-with-radare2", process.execPath, "file_headers", "--json"],
      environment,
    ),
  );
  const result = observation.normalized_result;
  if (
    observation.provider?.id !== "radare2" ||
    result?.exit_code !== 0 ||
    result.output_truncated !== false ||
    !JSON.parse(result.stdout)?.arch
  )
    throw new Error(
      "Packaged radare2 inspection did not identify the host executable",
    );
}
