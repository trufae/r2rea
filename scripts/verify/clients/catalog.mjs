import assert from "node:assert/strict";
import { contractsForToolFamilies } from "#dist/contracts/toolFamilies.js";
import { PRODUCT_IDENTITY } from "#dist/identity.js";

export const scopedFamilies = "native,session";
export const serverKey = PRODUCT_IDENTITY.mcpServerKey;

/** Only setup receives the family selection. The native client must load it
 * from its registration and forward exactly that catalog to the model. */
export function clientCatalogFixture(
  mode,
  readContracts = contractsForToolFamilies,
) {
  const scoped = mode === "scoped-chat";
  const all = readContracts(undefined);
  const expected = scoped
    ? readContracts(new Set(scopedFamilies.split(",")))
    : all;
  assert(expected.length > 0, "The selected client catalog must contain tools");
  const assertNames = (names, prefix = "") => {
    assert.deepEqual(
      [...names].sort(),
      expected.map(({ name }) => prefix + name).sort(),
      "The native client must expose exactly the configured REA catalog",
    );
  };
  return {
    setupArguments: scoped ? ["--tool-families", scopedFamilies] : [],
    discoveryTool:
      mode === "call" ? "analyze_javascript_application" : "binary_session",
    assertNames,
    check(tools, prefix) {
      const known = new Set(all.map(({ name }) => prefix + name));
      const rea = tools.filter(({ name }) =>
        prefix ? name.startsWith(prefix) : known.has(name),
      );
      assertNames(
        rea.map(({ name }) => name),
        prefix,
      );
      return rea;
    },
  };
}
