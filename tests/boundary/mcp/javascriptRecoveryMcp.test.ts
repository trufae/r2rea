import { expect, it, vi } from "vitest";

import { createApplicationMcpHarness } from "../../fixtures/applicationMcpHarness.js";

it("keeps JavaScript source recovery outside the shipped MCP catalog", async () => {
  const recover = vi.fn(() => {
    throw new Error("disabled recovery provider must not run");
  });
  const { client } = await createApplicationMcpHarness({
    serverOptions: { javascriptRecovery: { recover } },
  });
  const { tools } = await client.listTools();
  const names = tools.map(({ name }) => name);
  expect(names).toContain("binary_session");
  expect(names).not.toContain("recover_javascript_sources");

  await expect(
    client.callTool({ name: "recover_javascript_sources", arguments: {} }),
  ).rejects.toThrow("The requested MCP tool is not advertised");
  expect(recover).not.toHaveBeenCalled();
});
