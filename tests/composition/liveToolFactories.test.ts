import { expect, it, vi } from "vitest";
import { createFridaInstrumentationProvider } from "../../src/composition/frida.js";

it("keeps Frida binding acquisition lazy and one owner's shutdown local", async () => {
  // Only the binding boundary is simulated; neither native Frida nor a target
  // is acquired in this factory/lifetime test.
  const load = vi.fn(async () => {
    throw new Error("Authored fixture has no native Frida binding");
  });
  const first = createFridaInstrumentationProvider({
    deviceManagerLoader: load,
  });
  const second = createFridaInstrumentationProvider({
    deviceManagerLoader: load,
  });
  try {
    expect(load).not.toHaveBeenCalled();
    await first.closeAll();
    expect(load).not.toHaveBeenCalled();
    expect(await first.listDevices()).toMatchObject({
      ok: false,
      error: { reason: expect.stringContaining("shutting down") },
    });
    expect(load).not.toHaveBeenCalled();
    expect((await second.listDevices()).ok).toBe(false);
    expect(load).toHaveBeenCalledTimes(1);
  } finally {
    await Promise.all([first.closeAll(), second.closeAll()]);
  }
});
