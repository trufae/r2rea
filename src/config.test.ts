import { describe, expect, it } from "vitest";

import { launchAnalysisSetting } from "./config/analysisSettings.js";
import { ConfigurationError } from "./domain/configurationErrors.js";
import {
  inspectNativeAnalysisConfiguration,
  parseConfig,
} from "./config/parseConfig.js";
import {
  parseEnvironmentValues,
  parseJebMcpTimeoutMs,
} from "./config/environment.js";
import { projectAnalysisError } from "./domain/analysisErrorProjection.js";

it("still rejects a NUL in an unresolved expression", () => {
  const result = parseEnvironmentValues(
    { REA_REGEX_MATCHING_DEADLINE_MS: "${TIMEOUT}\0private" },
    new Set(["REA_REGEX_MATCHING_DEADLINE_MS"]),
  );
  expect(result.ok).toBe(false);
  if (!result.ok) expect(JSON.stringify(result.error)).not.toContain("private");
});

it("refuses an unsafe ASAR listing launch value at registration", () => {
  const setting = "REA_ASAR_MAX_LISTING_BYTES";
  const environment = { [setting]: "9007199254740992" };
  expect(
    launchAnalysisSetting("asar.max_listing_bytes", environment),
  ).toMatchObject({
    ok: false,
    error: {
      _tag: "ConfigurationError",
      settings: [expect.objectContaining({ setting })],
    },
  });
});

it.each([
  ["unknown value", { CALLER_SETTING: "private\0value" }],
  ["unknown name", { ["CALLER\0SETTING"]: "private value" }],
  ["known path", { REA_TARGET_PATH: "private\0path" }],
] as const)(
  "rejects a NUL in an environment %s without exposing its value",
  (_name, environment) => {
    for (const result of [
      parseEnvironmentValues(environment),
      parseConfig(environment),
    ]) {
      if (result.ok) throw new Error("Expected invalid environment");
      expect(result.error.settings).toHaveLength(1);
      expect(result.error.settings[0]?.constraint).toContain("NUL");
      expect(JSON.stringify(projectAnalysisError(result.error))).not.toContain(
        "private",
      );
    }
  },
);

it("accepts ordinary custom environment strings and omitted values", () => {
  expect(
    parseEnvironmentValues({
      CALLER_SETTING: "\nvalue=one;二\t",
      EMPTY_SETTING: "",
      OMITTED_SETTING: undefined,
    }).ok,
  ).toBe(true);
});

describe("runtime configuration", () => {
  it("preserves a selected MCP input allowance for deferred startup and refuses disabling values", () => {
    expect(parseConfig({ REA_MCP_MAX_INPUT_ELEMENTS: "8192" })).toMatchObject({
      ok: true,
      value: { mcpMaxInputElements: 8192 },
    });
    const invalid = parseConfig({ REA_MCP_MAX_INPUT_ELEMENTS: "Infinity" });
    expect(invalid.ok).toBe(false);
    if (invalid.ok)
      throw new Error(
        "Infinite MCP input allowance must not be accepted from the environment",
      );
    expect(invalid.error.settings).toEqual([
      {
        setting: "REA_MCP_MAX_INPUT_ELEMENTS",
        constraint: expect.stringContaining("positive decimal safe integer"),
      },
    ]);
  });
  it("preserves a selected tools/list page budget for deferred startup", () => {
    const selected = parseConfig({ REA_MCP_TOOLS_LIST_PAGE_BYTES: "524288" });
    if (!selected.ok) throw selected.error;
    expect(selected.value.mcpToolsListPageBudget).toMatchObject({
      setting: "REA_MCP_TOOLS_LIST_PAGE_BYTES",
      bytes: 524288,
      source: "setting",
    });
    const empty = parseConfig({});
    if (!empty.ok) throw empty.error;
    expect(empty.value.mcpToolsListPageBudget).toBeUndefined();
  });
  it("allows target-free startup and applies runtime defaults", () => {
    const empty = parseConfig({});
    expect(empty.ok).toBe(true);
    if (empty.ok) {
      expect(empty.value.targetPath).toBeUndefined();
      expect(empty.value.analysisProvider).toBe("auto");
    }
    const result = parseConfig({ REA_TARGET_PATH: "/usr/bin/true" });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.targetPath).toBe("/usr/bin/true");
      expect(result.value.logLevel).toBe("info");
      expect(result.value.referenceSourcePolicy).toEqual({
        secretPatterns: [],
      });
    }
  });

  it("parses one shared provider selector and rejects unstable IDs", () => {
    expect(parseConfig({ REA_ANALYSIS_PROVIDER: "radare2" })).toMatchObject({
      ok: true,
      value: { analysisProvider: "radare2" },
    });
    expect(parseConfig({ REA_ANALYSIS_PROVIDER: "auto" })).toMatchObject({
      ok: true,
      value: { analysisProvider: "auto" },
    });
    for (const invalid of ["", "Auto", "ghidra_1", "ghidra "])
      expect(parseConfig({ REA_ANALYSIS_PROVIDER: invalid }).ok).toBe(false);
  });

  it("rejects a relative Java path", () => {
    expect(parseConfig({ JAVA_HOME: "relative/jdk" }).ok).toBe(false);
  });
});

describe("native configuration diagnostics", () => {
  it("reports invalid native launch seeds while ignoring the JEB-only timeout", () => {
    expect(inspectNativeAnalysisConfiguration({})).toEqual({ issues: [] });
    expect(
      inspectNativeAnalysisConfiguration({ REA_JEB_MCP_TIMEOUT_MS: "abc" }),
    ).toEqual({ issues: [] });
    expect(parseConfig({ REA_JEB_MCP_TIMEOUT_MS: "abc" }).ok).toBe(true);
    const rejected = inspectNativeAnalysisConfiguration({
      REA_ANALYSIS_PROVIDER: "Radare2",
      REA_REGEX_MATCHING_DEADLINE_MS: "abc",
    });
    expect(rejected.issues.map(({ setting }) => setting)).toEqual([
      "REA_ANALYSIS_PROVIDER",
      "REA_REGEX_MATCHING_DEADLINE_MS",
    ]);
    expect(
      parseConfig({
        REA_ANALYSIS_PROVIDER: "Radare2",
        REA_REGEX_MATCHING_DEADLINE_MS: "abc",
      }).ok,
    ).toBe(false);
  });
});

describe("runtime collection configuration", () => {
  it("rejects empty exclusion patterns", () => {
    expect(parseConfig({ REA_REFERENCE_SECRET_PATTERNS_JSON: '[""]' }).ok).toBe(
      false,
    );
  });

  it("parses supported log levels and rejects unknown levels", () => {
    const configured = parseConfig({ REA_LOG_LEVEL: "debug" });
    expect(configured.ok && configured.value.logLevel).toBe("debug");
    expect(parseConfig({ REA_LOG_LEVEL: "verbose" }).ok).toBe(false);
  });

  it("parses reference source secret patterns", () => {
    const result = parseConfig({
      REA_REFERENCE_SECRET_PATTERNS_JSON: '["*.env", "*.pem", "secrets/"]',
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.referenceSourcePolicy).toEqual({
        secretPatterns: ["*.env", "*.pem", "secrets/"],
      });
    }
  });

  it.each(["not-json", "{}", '["*.ok", 1]'])(
    "rejects invalid reference source secret patterns: %s",
    (encoded) => {
      expect(
        parseConfig({ REA_REFERENCE_SECRET_PATTERNS_JSON: encoded }).ok,
      ).toBe(false);
    },
  );
});

describe("configuration failure diagnostics", () => {
  it.each(["1", "90000", "2147483647"])(
    "accepts Swift compile deadline %s",
    (value) => {
      expect(
        parseEnvironmentValues({ REA_SWIFTC_COMPILE_TIMEOUT_MS: value }),
      ).toMatchObject({
        ok: true,
        value: { REA_SWIFTC_COMPILE_TIMEOUT_MS: Number(value) },
      });
    },
  );

  it.each(["", "0", "-1", "1.5", "1e3", "invalid", "2147483648"])(
    "rejects malformed Swift compile deadline %j with its setting",
    (value) => {
      const result = parseConfig({ REA_SWIFTC_COMPILE_TIMEOUT_MS: value });
      if (result.ok) throw new Error("Expected invalid Swift compile deadline");
      expect(projectAnalysisError(result.error)).toMatchObject({
        code: "configuration_invalid",
        category: "invalid_input",
        details: {
          settings: [
            {
              setting: "REA_SWIFTC_COMPILE_TIMEOUT_MS",
              constraint: expect.any(String),
            },
          ],
        },
      });
    },
  );

  it.each([["JAVA_HOME", "./jdk"]])(
    "names the rejected %s and its absolute-path constraint",
    (setting, value) => {
      const result = parseConfig({ [setting]: value });
      expect(result.ok).toBe(false);
      if (result.ok) return;
      const projected = projectAnalysisError(result.error);
      expect(projected).toMatchObject({
        code: "configuration_invalid",
        category: "invalid_input",
        message: expect.stringContaining(setting),
        remediation: { action: expect.stringContaining(setting) },
        details: {
          settings: [
            { setting, constraint: expect.stringMatching(/absolute/iu) },
          ],
        },
      });
      expect(projected.message).toMatch(/absolute/iu);
      expect(projected.remediation.action).toMatch(/correct/iu);
      // The rejected value itself is not echoed.
      expect(JSON.stringify(projected)).not.toContain(value);
    },
  );

  it("names settings rejected by their own parsers", () => {
    const result = parseConfig({
      REA_REFERENCE_SECRET_PATTERNS_JSON: "not-json",
    });
    expect(result.ok).toBe(false);
    if (!result.ok)
      expect(projectAnalysisError(result.error)).toMatchObject({
        details: {
          settings: [
            {
              setting: "REA_REFERENCE_SECRET_PATTERNS_JSON",
              constraint:
                "REA_REFERENCE_SECRET_PATTERNS_JSON must be valid JSON",
            },
          ],
        },
      });
  });
});

describe("JEB MCP timeout configuration", () => {
  it("stays optional and validates the caller-selected environment value", () => {
    expect(parseJebMcpTimeoutMs(undefined)).toEqual({
      ok: true,
      value: undefined,
    });
    expect(parseJebMcpTimeoutMs("900000")).toEqual({
      ok: true,
      value: 900_000,
    });
    expect(
      parseEnvironmentValues({ REA_JEB_MCP_TIMEOUT_MS: "900000" }).ok,
    ).toBe(true);
  });

  it.each(["", "0", "-1", "1.5", "1e3", "invalid", "2147483648"])(
    "rejects malformed timeout %j with its setting",
    (value) => {
      const result = parseJebMcpTimeoutMs(value);
      if (result.ok) throw new Error("Expected invalid JEB MCP timeout");
      expect(projectAnalysisError(result.error)).toMatchObject({
        details: {
          settings: [
            {
              setting: "REA_JEB_MCP_TIMEOUT_MS",
              constraint: expect.any(String),
            },
          ],
        },
      });
    },
  );
});
