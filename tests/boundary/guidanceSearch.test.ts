import { expect, it } from "vitest";
import { ArtifactResourceScope } from "../../src/resources/ArtifactResourceScope.js";
import {
  readGuidanceSection,
  searchGuidance,
} from "../../src/application/GuidanceAccess.js";

it.each([
  ["Flutter Dart", "r2flutter -jH"],
  ["Hermes bytecode", "pd:hf"],
  ["Unity", "r2unity-ij"],
  ["r2hexpat", "hexpatj"],
  ["r2yara", "yara_matches"],
  ["firmware regions", "file_regions"],
  ["r2frida", "I/O plugin"],
])("finds the installed plugin guide for %s", async (query, expected) => {
  const resources = new ArtifactResourceScope();
  try {
    const focused = await searchGuidance({ query }, resources);
    if (!focused.ok) throw focused.error;
    if (focused.value.status !== "matches")
      throw new Error("Expected guidance matches");
    const [match] = focused.value.matches;
    if (!match) throw new Error("Missing first section");
    const read = await readGuidanceSection(
      { locator: match.locator },
      resources,
    );
    if (!read.ok) throw read.error;
    expect(read.value).toMatchObject({
      status: "section",
      heading: match.heading,
      content: expect.stringContaining(expected),
    });
  } finally {
    await resources.close();
  }
});
