import { minimalElfImage } from "./nativeHeaders.js";
import { createTestTempFile } from "./temporaryDirectory.js";

/** A regular ELF file with no code, suitable for testing session selection. */
export const createNativeTargetFile = (prefix: string): Promise<string> =>
  createTestTempFile(prefix, "fixture.elf", minimalElfImage());
