import { readFile, rm } from "node:fs/promises";

import { expect, onTestFinished } from "vitest";

import type { createServer } from "../../src/server/createServer.js";
import {
  createApplicationMcpHarness,
  type ApplicationMcpHarness,
} from "../fixtures/applicationMcpHarness.js";
import { createTestBinarySession } from "../fixtures/binarySession.js";

export const waitForStartedFile = async (path: string): Promise<void> => {
  await expect
    .poll(() => readFile(path, "utf8").catch(() => ""))
    .toBe("started");
};

export const createProviderEnvironmentMcpHarness = async (options: {
  readonly directory: string;
  readonly clientName: string;
  readonly serverOptions: NonNullable<Parameters<typeof createServer>[1]>;
}) => {
  let closeHarness: ApplicationMcpHarness["close"] | undefined;
  let directoryOwned = true;
  let closing: Promise<void> | undefined;
  const close = (): Promise<void> => {
    if (closing !== undefined) return closing;
    const attempt = (async () => {
      await closeHarness?.();
      if (!directoryOwned) return;
      await rm(options.directory, { recursive: true, force: true });
      directoryOwned = false;
    })();
    closing = attempt;
    void attempt.catch(() => {
      if (closing === attempt) closing = undefined;
    });
    return attempt;
  };
  onTestFinished(close);

  try {
    const harness = await createApplicationMcpHarness({
      session: createTestBinarySession(() => {
        throw new Error("No binary analysis provider should start");
      }),
      serverOptions: options.serverOptions,
      clientIdentity: { name: options.clientName, version: "1" },
      registerCleanup: (close) => {
        closeHarness = close;
      },
    });
    return { client: harness.client, close };
  } catch (cause) {
    try {
      await close();
    } catch (cleanup) {
      throw new AggregateError(
        [cause, cleanup],
        "Provider environment MCP harness setup and cleanup failed",
        { cause },
      );
    }
    throw cause;
  }
};
