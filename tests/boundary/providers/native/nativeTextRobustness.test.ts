import { expect, it } from "vitest";

import { readPlistJson } from "../../../../src/native/parsers/plist.js";

it("accepts a byte-order mark before plist JSON", () => {
  const parsed = readPlistJson(
    '\uFEFF{"CFBundleIdentifier":"com.owned.fixture"}',
  ).project();
  if (!parsed.ok) throw new Error("expected plist JSON to parse");
  expect(parsed.value.bundle.identifier).toBe("com.owned.fixture");
});
