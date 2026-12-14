import {
  expandCapabilitiesOutput,
  expandProviderOutput,
} from "./lib/mcp-verifier-results.mjs";

/** Verify packaged capabilities, providers, and radare2 selection. */
export async function verifyPackageCapabilitiesAndSearch({
  commands,
  searchPath,
  cli,
  environment,
}) {
  const capabilities = expandCapabilitiesOutput(
    JSON.parse(
      await commands.run(cli, ["capabilities", "--json"], environment),
    ),
  );
  if (!Array.isArray(capabilities.capabilities))
    throw new Error("packaged capabilities CLI failed");
  const providers = expandProviderOutput(
    JSON.parse(await commands.run(cli, ["providers", "--json"], environment)),
  );
  const candidates = providers.analysis_provider_candidates;
  if (
    !Array.isArray(candidates) ||
    candidates.some(
      (candidate) =>
        typeof candidate?.provider?.id !== "string" ||
        candidate.selected !== false,
    ) ||
    providers.analysis_provider_binding !== null ||
    candidates.find(({ provider }) => provider?.id === "radare2")
      ?.target_support?.status !== "unknown"
  )
    throw new Error("packaged providers CLI failed");
  const searchResult = JSON.parse(
    await commands.run(
      cli,
      ["search", searchPath, "fixture", "--provider", "radare2", "--json"],
      environment,
    ),
  );
  if (
    searchResult.operation !== "search_strings" ||
    !Array.isArray(searchResult.normalized_result)
  )
    throw new Error(
      `packaged search CLI failed: ${JSON.stringify(searchResult)}`,
    );
}
