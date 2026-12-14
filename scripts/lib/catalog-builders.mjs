import { assertSameNames, names } from "./catalog-core.mjs";

/** Build tool-family counts and sorted tool-name lists. */
export const toolFamilyCatalog = (sources, published) => {
  const families = sources.toolFamilies.TOOL_FAMILY_DEFINITIONS.flatMap(
    ({ id, surface, contracts }) => {
      const tools = names(contracts.filter(({ name }) => published.has(name)));
      return tools.length ? [{ id, surface, count: tools.length, tools }] : [];
    },
  );
  assertSameNames(
    "Published tool families",
    families.flatMap(({ tools }) => tools),
    [...published],
  );
  const familyTotal = families.reduce(
    (total, family) => total + family.count,
    0,
  );
  if (
    familyTotal !== published.size ||
    familyTotal !==
      sources.catalogIdentity.DEFAULT_CATALOG_IDENTITY.counts.mcp_tools
  )
    throw new Error(
      "Tool family inventory does not match the published catalog",
    );
  return { total: familyTotal, families };
};

/** Derive provider capabilities from the same static declarations used by composition. */
export const providerCatalog = (sources, published) => {
  const contractNames = new Set(
    sources.toolContracts.TOOL_CONTRACTS.map(({ name }) => name),
  );
  const providers = new Map();
  for (const declaration of Object.values(
    sources.capabilityDeclarations.CAPABILITY_DECLARATIONS,
  )) {
    for (const { identity, operations } of declaration.providers) {
      let provider = providers.get(identity.id);
      if (provider === undefined) {
        provider = { ...identity, capabilities: new Set() };
        providers.set(identity.id, provider);
      } else if (
        provider.name !== identity.name ||
        provider.version !== identity.version
      ) {
        throw new TypeError(
          `Provider ${identity.id} has conflicting source identities`,
        );
      }
      let selectedOperations = operations;
      if (!Array.isArray(operations)) {
        const contracts =
          sources.toolContracts.TOOL_CONTRACT_GROUPS[operations.group];
        if (contracts === undefined)
          throw new TypeError(
            `Provider ${identity.id} declares an unknown contract group: ${operations.group}`,
          );
        selectedOperations = contracts.map(({ name }) => name);
      }
      for (const operation of selectedOperations) {
        if (!contractNames.has(operation))
          throw new TypeError(
            `Provider ${identity.id} declares an unknown analyst operation: ${operation}`,
          );
        if (!published || published.has(operation))
          provider.capabilities.add(operation);
      }
    }
  }
  return [...providers.values()]
    .filter(({ capabilities }) => capabilities.size > 0)
    .map(({ id, name, version, capabilities }) => ({
      id,
      name,
      version,
      capabilities: [...capabilities].sort((left, right) =>
        left.localeCompare(right),
      ),
    }))
    .sort((left, right) => left.id.localeCompare(right.id));
};
