import { expect, it } from "vitest";
import { analysisSettingDefinition } from "./analysisSettingDefinitions.js";

it("advertises the operations that consume each migrated setting", () => {
  const operations = (id: Parameters<typeof analysisSettingDefinition>[0]) =>
    analysisSettingDefinition(id).operations;
  expect(operations("debugger.command_deadline_ms")).toEqual([
    "start_radare2_session",
    "radare2_command",
  ]);
  expect(operations("windows.change_time_drift_ms")).toContain(
    "inspect_artifact",
  );
});
