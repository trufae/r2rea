import { expect, it } from "vitest";
import {
  DEBUGGER_COMMAND_DEADLINE_SETTING,
  parseDebuggerCommandDeadline,
} from "./debuggerSessionLimits.js";

it("keeps the radare2 deadline independent of retired session limits", () => {
  const parsed = parseDebuggerCommandDeadline({
    REA_DEBUGGER_MAX_SESSIONS: "invalid",
  });
  if (!parsed.ok) throw parsed.error;
  expect(parsed.value).toMatchObject({
    setting: DEBUGGER_COMMAND_DEADLINE_SETTING,
    value: 120000,
    source: "default",
    unit: "ms",
  });
  expect(
    parseDebuggerCommandDeadline({
      [DEBUGGER_COMMAND_DEADLINE_SETTING]: "2000",
    }),
  ).toMatchObject({
    ok: true,
    value: { value: 2000, source: "setting" },
  });
});

it.each(["", "0", "-2", "1.5", "2147483648"])(
  "rejects invalid radare2 command deadlines (%s)",
  (value) => {
    expect(
      parseDebuggerCommandDeadline({
        [DEBUGGER_COMMAND_DEADLINE_SETTING]: value,
      }).ok,
    ).toBe(false);
  },
);
