import { FIRMWARE_TOOL_REQUIREMENTS } from "../contracts/firmware/firmwareToolRequirements.js";

/** Catalog identity for explicit firmware extraction. */
export const UNBLOB_PROVIDER_IDENTITY = {
  id: "unblob",
  name: FIRMWARE_TOOL_REQUIREMENTS.unblob.name,
  version: FIRMWARE_TOOL_REQUIREMENTS.unblob.version,
} as const;
