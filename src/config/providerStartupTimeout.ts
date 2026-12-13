import { MAX_NODE_TIMER_DELAY_MS } from "../domain/analysisResourceLimits.js";
import { positiveDecimalIntegerSchema } from "../domain/positiveDecimalInteger.js";

/** Default deadline for Darwin ownership-helper `swiftc` compilation. */
/** Fresh Swift SDK cache took ~88s on the supported Intel macOS VM. */
export const DEFAULT_SWIFTC_COMPILE_TIMEOUT_MS = 120_000;

/** Parse the optional setting without reading the ambient process environment. */
export const providerStartupTimeoutSchema = positiveDecimalIntegerSchema(
  1,
  MAX_NODE_TIMER_DELAY_MS,
  "must be a positive decimal integer",
);
