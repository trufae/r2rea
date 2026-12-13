import type { Logger } from "pino";

import { createIl2cppMetadataService } from "../composition/il2cpp.js";
import { IL2CPP_TOOL_CONTRACTS } from "../contracts/il2cpp/il2cppToolContracts.js";
import { contractNamed } from "./contractCliDescription.js";
import { registerContractCommand } from "./contractCommand.js";
import { deliverCompleteWithService } from "./contractCommandRunners.js";
import type { CliInstance } from "./types.js";

/** CLI and MCP share inspection; one-shot summaries preserve a complete Evidence file. */
export const registerIl2cppCommands = (
  cli: CliInstance,
  logger: Logger,
): void => {
  registerContractCommand(
    cli,
    logger,
    contractNamed(IL2CPP_TOOL_CONTRACTS, "inspect_il2cpp_metadata"),
    {
      description:
        "Inventory IL2CPP global-metadata.dat names, owners and string literals, optionally linking method addresses from the native binary",
      positionals: ["path"],
      callerPaths: ["path", "binary_path"],
      evidenceDelivery: true,
      fields: {
        path: {
          description:
            "Local global-metadata.dat (version 24, 27, 29, 31 or 39)",
        },
        binary_path: {
          name: "binary",
          description:
            "Matching native binary (Mach-O GameAssembly.dylib, PE GameAssembly.dll or ELF libil2cpp.so) to link method addresses; read only",
        },
        binary_architecture: {
          name: "architecture",
          description: "Slice of a universal Mach-O binary",
        },
        generic_instances: {
          description:
            "Also link generic method instances (Type<Args>$$Method<Args>); needs --binary",
        },
        max_native_index_bytes: {
          description:
            "Estimated bytes for an ELF --binary's relocated-pointer index (default 1073741824); raise when linking stops at this allowance; needs --binary",
        },
      },
    },
    deliverCompleteWithService(createIl2cppMetadataService, "il2cpp-metadata"),
  );
};
