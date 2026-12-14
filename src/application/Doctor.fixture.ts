import { DEFAULT_CATALOG_IDENTITY } from "../contracts/catalog/catalogIdentity.js";
import { PRODUCT_IDENTITY } from "../identity.js";
import type { DoctorHost } from "./Doctor.js";

/** Healthy recording host for focused doctor and projection tests. */
export const createDoctorHostFixture = (
  overrides: Partial<DoctorHost> = {},
): DoctorHost => ({
  platform: "darwin",
  homeDirectory: "/fixture/home",
  architecture: "x64",
  runtime: { id: "node", version: "24.22.1" },
  macosVersion: () => Promise.resolve("14.0"),
  inspectTarget: async (path) => {
    throw new Error(`Unexpected target check for ${path}`);
  },
  installedSkillIdentity: () =>
    Promise.resolve({
      version: PRODUCT_IDENTITY.skillVersion,
      toolCount: DEFAULT_CATALOG_IDENTITY.counts.mcp_tools,
      canonical: true,
    }),
  ...overrides,
});

/** The explicit scope's checks; an audit-wide report has none. */
export const scopeChecksOf = <Check>(report: {
  readonly scope_checks?: readonly Check[];
}): readonly Check[] => {
  if (report.scope_checks === undefined)
    throw new Error("Expected an explicit-scope doctor report");
  return report.scope_checks;
};
