import { describe, expect, it } from "vitest";
import { expectResultValue } from "../../tests/support/expectResultValue.js";
import { HOST_PLATFORM } from "../platform/HostPlatform.js";

import {
  parseClientConfiguration,
  serializeClientConfiguration,
  shadowedClientServers,
  withClientServers,
} from "./ClientConfigurationDocument.js";
import { parseClientToml } from "./ClientConfigurationToml.js";

const SIBLING_TOML = [
  "# Top-level Vibe configuration",
  'active_model = "devstral-2"',
  "enable_mcp = true",
  "",
  "# Existing local peer server",
  "[[mcp_servers]]",
  'name = "fetch_server"',
  'transport = "stdio"',
  'command = "uvx"',
  'args = ["mcp-server-fetch"]',
  "",
  "[mcp_servers.env]",
  'HTTP_PROXY = "http://127.0.0.1:8080"',
  "",
  "# Existing remote peer server",
  "[[mcp_servers]]",
  'name = "mistralai"',
  'transport = "streamable-http"',
  'url = "https://api.mistral.ai/mcp"',
  "",
  "[mcp_servers.auth]",
  'type = "static"',
  'api_key_env = "MISTRAL_API_KEY"',
  "",
  "[tools]",
  'auto_approve = ["read_file"]',
  "",
].join("\n");

const REA_ENTRY = {
  name: "r2rea",
  transport: "stdio",
  command: "/opt/node/bin/node",
  args: ["/opt/r2rea/scripts/rea.mjs", "mcp"],
  env: { GHIDRA_INSTALL_DIR: "/opt/ghidra" },
};

const serializeVibeServers = (
  configuration: Parameters<typeof withClientServers>[0],
  servers: Parameters<typeof withClientServers>[1],
  source: string | undefined,
) =>
  expectResultValue(
    serializeClientConfiguration(
      withClientServers(configuration, servers, HOST_PLATFORM.platform),
      "vibe",
      source,
    ),
  );

describe("Mistral Vibe TOML configuration", () => {
  it("creates a fresh [[mcp_servers]] config from an empty document", () => {
    const parsed = expectResultValue(parseClientConfiguration("", "vibe"));
    const serialized = serializeVibeServers(
      parsed,
      { r2rea: REA_ENTRY },
      undefined,
    );
    expect(serialized).toContain("[[mcp_servers]]");
    expect(serialized).toContain('name = "r2rea"');
    expect(serialized).toContain('transport = "stdio"');
    expect(serialized).toContain("[mcp_servers.env]");
    expect(parseClientToml(serialized)).toEqual({
      mcp_servers: [REA_ENTRY],
    });
  });

  it.each(["\n", "\r\n"] as const)(
    "adds, updates, and removes r2rea while preserving siblings, unrelated TOML, and comments (%j)",
    (eol) => {
      const source = SIBLING_TOML.replaceAll("\n", eol);
      const parsed = expectResultValue(
        parseClientConfiguration(source, "vibe"),
      );
      expect(Object.keys(parsed.servers)).toEqual([
        "fetch_server",
        "mistralai",
      ]);

      // Add r2rea
      const addedText = serializeVibeServers(
        parsed,
        { ...parsed.servers, r2rea: REA_ENTRY },
        source,
      );
      for (const comment of [
        "# Top-level Vibe configuration",
        "# Existing local peer server",
        "# Existing remote peer server",
      ])
        expect(addedText).toContain(comment);
      if (eol === "\r\n")
        expect(addedText.replaceAll("\r\n", "")).not.toContain("\n");
      const afterAdd = expectResultValue(
        parseClientConfiguration(addedText, "vibe"),
      );
      expect(afterAdd.document.mcp_servers).toHaveLength(3);
      expect(afterAdd.servers.r2rea).toEqual(REA_ENTRY);
      expect(afterAdd.document.active_model).toBe("devstral-2");
      expect(afterAdd.document.tools).toEqual({ auto_approve: ["read_file"] });

      // Update r2rea in place
      const updatedEntry = {
        ...REA_ENTRY,
        command: "/opt/node24/bin/node",
      };
      const updatedText = serializeVibeServers(
        afterAdd,
        { ...afterAdd.servers, r2rea: updatedEntry },
        addedText,
      );
      const afterUpdate = expectResultValue(
        parseClientConfiguration(updatedText, "vibe"),
      );
      expect(afterUpdate.document.mcp_servers).toHaveLength(3);
      expect(afterUpdate.servers.r2rea).toEqual(updatedEntry);

      // Remove r2rea
      const { r2rea: removed, ...remainingServers } = afterUpdate.servers;
      expect(removed).toBeDefined();
      const removedText = serializeVibeServers(
        afterUpdate,
        remainingServers,
        updatedText,
      );
      const afterRemove = expectResultValue(
        parseClientConfiguration(removedText, "vibe"),
      );
      expect(afterRemove.document).toEqual(parsed.document);
      expect(removedText).toContain("# Existing local peer server");
      expect(removedText).toContain("# Existing remote peer server");
    },
  );

  it("edits root inline mcp_servers array while preserving peers and comments", () => {
    const source = [
      'active_model = "devstral-2"',
      'mcp_servers = [{ name = "peer", transport = "stdio", command = "uvx", args = ["peer"] }] # inline note',
      "",
    ].join("\n");
    const parsed = expectResultValue(parseClientConfiguration(source, "vibe"));
    const withRea = serializeVibeServers(
      parsed,
      { ...parsed.servers, r2rea: REA_ENTRY },
      source,
    );
    expect(withRea).toContain("# inline note");
    const reparsed = expectResultValue(
      parseClientConfiguration(withRea, "vibe"),
    );
    expect(reparsed.document.mcp_servers).toHaveLength(2);
    expect(reparsed.servers.r2rea).toEqual(REA_ENTRY);

    const { r2rea: _removed, ...rest } = reparsed.servers;
    const removed = serializeVibeServers(reparsed, rest, withRea);
    expect(
      expectResultValue(parseClientConfiguration(removed, "vibe")).document,
    ).toEqual(parsed.document);
  });

  it("updates an inline r2rea entry before a peer in place without erasing unrelated comments", () => {
    const source = [
      "# Top-level user comment",
      'active_model = "devstral-2" # model note',
      'mcp_servers = [{ name = "r2rea", transport = "stdio", command = "/old/node", args = ["/old/r2rea", "mcp"] }, { name = "peer", transport = "stdio", command = "uvx", args = ["peer"] }] # inline note',
      "# Footer comment",
      "",
    ].join("\n");
    const parsed = expectResultValue(parseClientConfiguration(source, "vibe"));
    const updated = serializeVibeServers(
      parsed,
      { ...parsed.servers, r2rea: REA_ENTRY },
      source,
    );
    expect(updated).toContain("# Top-level user comment");
    expect(updated).toContain("# model note");
    expect(updated).toContain("# inline note");
    expect(updated).toContain("# Footer comment");
    const reparsed = expectResultValue(
      parseClientConfiguration(updated, "vibe"),
    );
    expect(reparsed.document.mcp_servers).toEqual([
      REA_ENTRY,
      {
        name: "peer",
        transport: "stdio",
        command: "uvx",
        args: ["peer"],
      },
    ]);
  });

  it("reports earlier duplicate same-name rows via shadowedClientServers and collapses duplicates on write", () => {
    const duplicated = [
      "[[mcp_servers]]",
      'name = "r2rea"',
      'transport = "stdio"',
      'command = "/first/node"',
      'args = ["/first/r2rea", "mcp"]',
      "",
      "[[mcp_servers]]",
      'name = "peer"',
      'transport = "stdio"',
      'command = "uvx"',
      'args = ["peer"]',
      "",
      "[[mcp_servers]]",
      'name = "r2rea"',
      'transport = "stdio"',
      'command = "/second/node"',
      'args = ["/second/r2rea", "mcp"]',
      "",
    ].join("\n");
    const parsed = expectResultValue(
      parseClientConfiguration(duplicated, "vibe"),
    );
    expect(shadowedClientServers(duplicated, parsed, "r2rea")).toEqual({
      servers: [
        {
          name: "r2rea",
          transport: "stdio",
          command: "/first/node",
          args: ["/first/r2rea", "mcp"],
        },
      ],
      legacyServers: [],
    });

    const collapsedText = serializeVibeServers(
      parsed,
      { ...parsed.servers, r2rea: REA_ENTRY },
      duplicated,
    );
    const reparsed = expectResultValue(
      parseClientConfiguration(collapsedText, "vibe"),
    );
    expect(reparsed.document.mcp_servers).toEqual([
      REA_ENTRY,
      {
        name: "peer",
        transport: "stdio",
        command: "uvx",
        args: ["peer"],
      },
    ]);
  });

  it("updates and removes a r2rea entry whose [mcp_servers.env] subtable is separated by an unrelated table without dropping comments", () => {
    const separated = [
      "# Top comment",
      'active_model = "devstral-2"',
      "",
      "[[mcp_servers]]",
      'name = "r2rea"',
      'transport = "stdio"',
      'command = "/old/node"',
      'args = ["/old/r2rea", "mcp"]',
      "",
      "# Unrelated section between r2rea and its env table",
      "[tools]",
      'auto_approve = ["read_file"]',
      "",
      "# Separated env subtable belonging to r2rea",
      "[mcp_servers.env]",
      'GHIDRA_INSTALL_DIR = "/old/ghidra"',
      "",
      "# Sibling server with its own env subtable",
      "[[mcp_servers]]",
      'name = "peer"',
      'transport = "stdio"',
      'command = "uvx"',
      'args = ["peer"]',
      "",
      "[mcp_servers.env]",
      'PEER_FLAG = "keep"',
      "",
    ].join("\n");
    const parsed = expectResultValue(
      parseClientConfiguration(separated, "vibe"),
    );

    // Update r2rea in place (changes launcher and env)
    const updatedText = serializeVibeServers(
      parsed,
      { ...parsed.servers, r2rea: REA_ENTRY },
      separated,
    );
    for (const comment of [
      "# Top comment",
      "# Unrelated section between r2rea and its env table",
      "# Separated env subtable belonging to r2rea",
      "# Sibling server with its own env subtable",
    ])
      expect(updatedText).toContain(comment);
    const afterUpdate = expectResultValue(
      parseClientConfiguration(updatedText, "vibe"),
    );
    expect(afterUpdate.document.tools).toEqual({ auto_approve: ["read_file"] });
    expect(afterUpdate.document.mcp_servers).toEqual([
      REA_ENTRY,
      {
        name: "peer",
        transport: "stdio",
        command: "uvx",
        args: ["peer"],
        env: { PEER_FLAG: "keep" },
      },
    ]);

    // Remove r2rea cleanly even when its [mcp_servers.env] is separated by [tools]
    const { r2rea: _removed, ...remaining } = parsed.servers;
    const removedText = serializeVibeServers(parsed, remaining, separated);
    for (const comment of [
      "# Top comment",
      "# Unrelated section between r2rea and its env table",
      "# Separated env subtable belonging to r2rea",
      "# Sibling server with its own env subtable",
    ])
      expect(removedText).toContain(comment);
    const afterRemove = expectResultValue(
      parseClientConfiguration(removedText, "vibe"),
    );
    expect(afterRemove.document.tools).toEqual({ auto_approve: ["read_file"] });
    expect(afterRemove.document.mcp_servers).toEqual([
      {
        name: "peer",
        transport: "stdio",
        command: "uvx",
        args: ["peer"],
        env: { PEER_FLAG: "keep" },
      },
    ]);
  });

  it("refuses an edit that cannot preserve unrelated text instead of silently rewriting and dropping comments", () => {
    const source = [
      "# Preserve this comment",
      'active_model = "devstral-2"',
      "",
    ].join("\n");
    const parsed = expectResultValue(parseClientConfiguration(source, "vibe"));
    const mutatedUnrelated = {
      ...withClientServers(
        parsed,
        { r2rea: REA_ENTRY },
        HOST_PLATFORM.platform,
      ),
      active_model: "other-model",
    };
    expect(
      serializeClientConfiguration(mutatedUnrelated, "vibe", source),
    ).toMatchObject({
      ok: false,
      error: {
        kind: "document",
        detail: expect.stringContaining("without altering unrelated"),
      },
    });
  });

  it.each([
    ["non-array mcp_servers table", '[mcp_servers.r2rea]\ncommand = "r2rea"\n'],
    ["scalar mcp_servers", 'mcp_servers = "bad"\n'],
    ["non-table entry", 'mcp_servers = ["not-a-table"]\n'],
    [
      "missing name",
      '[[mcp_servers]]\ntransport = "stdio"\ncommand = "r2rea"\n',
    ],
    [
      "blank name",
      '[[mcp_servers]]\nname = "   "\ntransport = "stdio"\ncommand = "r2rea"\n',
    ],
  ])("rejects malformed Vibe shape: %s", (_label, source) => {
    expect(parseClientConfiguration(source, "vibe")).toMatchObject({
      ok: false,
      error: { kind: "shape" },
    });
  });

  it("rejects malformed TOML syntax", () => {
    expect(
      parseClientConfiguration('[[mcp_servers]\nname = "r2rea"\n', "vibe"),
    ).toMatchObject({
      ok: false,
      error: { kind: "syntax" },
    });
  });
});
