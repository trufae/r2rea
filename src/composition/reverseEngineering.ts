import { HOST_PLATFORM } from "../platform/HostPlatform.js";
import type { ReverseEngineeringServiceRuntimeOptions } from "../application/reverse/ReverseEngineeringService.js";
import type {
  ReverseEngineeringCommandPort,
  ReverseEngineeringCommandSelection,
  ReverseEngineeringProviderCommand,
} from "../application/reverse/ReverseEngineeringCommandPort.js";
import { err, ok } from "../domain/result.js";
import { ReverseEngineeringService } from "../application/reverse/ReverseEngineeringService.js";
import {
  radare2InspectionCommand,
  radare2InspectionLimitations,
} from "../radare2/Radare2Inspection.js";
import {
  radare2Command,
  radare2CommandLimitations,
  radare2CommandRejection,
  RADARE2_COMMAND_REPAIR,
  RADARE2_PROVIDER_IDENTITY,
  RADARE2_VERSION_PROBE,
} from "../radare2/Radare2Command.js";
import {
  radiff2Command,
  RADIFF2_COMMAND_REPAIR,
  RADIFF2_PROVIDER_IDENTITY,
} from "../radare2/Radiff2Command.js";
import { resolveWindowsProviderExecutable } from "../process/resolveWindowsProviderExecutable.js";
export const createReverseEngineeringCommandPort = (
  environment: Readonly<NodeJS.ProcessEnv>,
  platform: NodeJS.Platform = HOST_PLATFORM.platform,
): ReverseEngineeringCommandPort => ({
  fileInspection: (input) =>
    selectCommand(
      environment.REA_R2_COMMAND ?? "radare2",
      environment,
      platform,
      {
        arguments: radare2InspectionCommand(input),
        limitations: radare2InspectionLimitations(input),
        identity: RADARE2_PROVIDER_IDENTITY,
        versionProbe: RADARE2_VERSION_PROBE,
        rejection: radare2CommandRejection,
        repair: RADARE2_COMMAND_REPAIR,
        environmentOverrides: { DEBUGINFOD_URLS: "" },
      },
    ),
  radare2: (input) =>
    selectCommand(
      environment.REA_R2_COMMAND ?? "radare2",
      environment,
      platform,
      {
        arguments: radare2Command(input),
        limitations: radare2CommandLimitations(input),
        identity: RADARE2_PROVIDER_IDENTITY,
        versionProbe: RADARE2_VERSION_PROBE,
        rejection: radare2CommandRejection,
        repair: RADARE2_COMMAND_REPAIR,
      },
    ),
  radiff2: (input) =>
    selectCommand(
      environment.REA_RADIFF2_COMMAND ?? "radiff2",
      environment,
      platform,
      {
        arguments: radiff2Command(input),
        identity: RADIFF2_PROVIDER_IDENTITY,
        repair: RADIFF2_COMMAND_REPAIR,
      },
    ),
});

/** Bind the configured executable, resolving Windows bare names on PATH. */
const selectCommand = (
  command: string,
  environment: Readonly<NodeJS.ProcessEnv>,
  platform: NodeJS.Platform,
  profile: Omit<ReverseEngineeringProviderCommand, "executable">,
): ReverseEngineeringCommandSelection => {
  if (platform !== "win32") return ok({ ...profile, executable: command });
  const resolved = resolveWindowsProviderExecutable(command, environment);
  if (resolved.ok) return ok({ ...profile, executable: resolved.value });
  return err({
    identity: profile.identity,
    repair: profile.repair,
    command,
    reason:
      resolved.error.kind === "not_found"
        ? { kind: "not_found" }
        : { kind: "invalid_pathext", extension: resolved.error.extension },
  });
};

/** Compose BYO reverse-engineering commands without acquiring tools at import time. */
export const createReverseEngineeringService = (
  environment: Readonly<NodeJS.ProcessEnv> = process.env,
  options: ReverseEngineeringServiceRuntimeOptions = {},
): ReverseEngineeringService => {
  const environmentSnapshot = { ...environment };
  return new ReverseEngineeringService({
    ...options,
    environment: environmentSnapshot,
    commands: createReverseEngineeringCommandPort(environmentSnapshot),
  });
};
