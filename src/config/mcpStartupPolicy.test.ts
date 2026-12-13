import { describe, expect, it } from "vitest";

import { explicitSetupRegistrationEnvironment } from "../application/SetupRegistrationEnvironment.js";
import {
  mcpProviderDeadlineAllowanceMs,
  recommendedMcpToolTimeoutMs,
} from "./mcpStartupPolicy.js";

const inputs = {
  hopperStartupTimeoutMs: 120_000,
} as const;

describe("MCP registration deadlines", () => {
  it("excludes retired engine startup time from radare2 calls", () => {
    const active = { ...inputs, analysisProvider: "radare2" };
    expect(mcpProviderDeadlineAllowanceMs(active)).toBe(0);
    expect(recommendedMcpToolTimeoutMs(active)).toBe(120_000);
  });
  it("forwards selected launch and response limits without copying transport credentials or unrelated settings", () => {
    expect(
      explicitSetupRegistrationEnvironment({
        REA_ASAR_MAX_HEADER_BYTES: "33554432",
        REA_MCP_MAX_RESPONSE_BYTES: "20971520",
        REA_TOKEN: "transport-only",
        UNRELATED: "dropped",
      }),
    ).toEqual({
      REA_ASAR_MAX_HEADER_BYTES: "33554432",
      REA_MCP_MAX_RESPONSE_BYTES: "20971520",
    });
  });
});
