import { GdbSessionManager } from "../gdb/GdbSessionManager.js";

/** Allocate a GDB session owner; acquisition remains explicit in start(). */
export const createGdbSessionManager = (
  environment: Readonly<NodeJS.ProcessEnv> = process.env,
  options: Omit<
    NonNullable<ConstructorParameters<typeof GdbSessionManager>[0]>,
    "environment"
  > = {},
): GdbSessionManager => new GdbSessionManager({ ...options, environment });
