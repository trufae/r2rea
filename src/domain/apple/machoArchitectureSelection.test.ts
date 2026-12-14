import { describe, expect, it } from "vitest";

import { selectRabin2Architecture } from "./machoArchitectureSelection.js";
import type { Rabin2Architecture } from "./rabin2.js";

const record = (
  name: string,
  file_offset: number | null,
  size: number | null = 4096,
): Rabin2Architecture => ({
  name,
  hidden: false,
  cpu_type: null,
  cpu_subtype: null,
  cpu_type_code: null,
  cpu_subtype_code: null,
  cpu_subtype_base: null,
  file_offset,
  size,
  alignment: null,
  limitations: [],
});

describe("selectRabin2Architecture", () => {
  it("refuses a policy-less name rabin2 lists twice instead of taking the first", () => {
    const available = [record("ppc", 4096), record("ppc", 8192)];
    expect(
      selectRabin2Architecture(
        { mode: "architecture", architecture: "ppc" },
        available,
      ),
    ).toMatchObject({ ok: false, error: { kind: "ambiguous_architecture" } });
    expect(
      selectRabin2Architecture({ mode: "architecture", architecture: "ppc" }, [
        record("ppc", 4096),
        record("i386", 8192),
      ]),
    ).toMatchObject({ ok: true, value: { toolName: "ppc" } });
  });

  it("separates an absent caller architecture from an undeclared admitted slice", () => {
    const available = [record("arm64", 4096)];
    expect(
      selectRabin2Architecture(
        { mode: "architecture", architecture: "x86" },
        available,
      ),
    ).toEqual({
      ok: false,
      error: {
        kind: "architecture_not_present",
        message: "rabin2 did not list i386; refusing to read another slice",
      },
    });
    expect(
      selectRabin2Architecture(
        {
          mode: "admitted",
          architecture: "arm64",
          slice: { offset: 8192, size: 4096 },
        },
        available,
      ),
    ).toMatchObject({ ok: false, error: { kind: "admitted_slice_mismatch" } });
  });

  it("refuses an admitted range rabin2 lists twice", () => {
    expect(
      selectRabin2Architecture(
        {
          mode: "admitted",
          architecture: "arm64",
          slice: { offset: 4096, size: 4096 },
        },
        [record("arm64", 4096), record("arm64e", 4096, null)],
      ),
    ).toMatchObject({ ok: false, error: { kind: "ambiguous_architecture" } });
  });
});
