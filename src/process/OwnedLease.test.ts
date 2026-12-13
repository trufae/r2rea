import { execFile } from "node:child_process";
import { createConnection, createServer, Server } from "node:net";
import { promisify } from "node:util";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it, onTestFinished, vi } from "vitest";
import { phaseGate } from "../../tests/support/lifecycleHarness.js";

import { sha256Hex } from "../kernel/sha256Hex.js";
import { AnalysisCleanupLease } from "../resources/AnalysisCleanupLease.js";
import { ArtifactResourceScope } from "../resources/ArtifactResourceScope.js";
// Unix socket paths have a short platform limit; the canonical system temp path can exceed it.
const createTestTempDirectory = async (prefix: string): Promise<string> => {
  const directory = await mkdtemp(join("/tmp", prefix));
  onTestFinished(() => rm(directory, { recursive: true, force: true }));
  return directory;
};

const injection = vi.hoisted(() => ({
  directory: undefined as string | undefined,
  admission: "accepted" as "accepted" | "not_private" | "access_denied",
  invalidateOnClose: false,
  closeCalls: 0,
  recoveryRemoveFailures: 0,
  staleRemoveFailure: false,
  socketPermissionsFailure: false,
}));

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...actual,
    chmod: async (...args: Parameters<typeof actual.chmod>) => {
      if (injection.socketPermissionsFailure)
        throw new Error("injected socket permission failure");
      return actual.chmod(...args);
    },
    rm: async (...args: Parameters<typeof actual.rm>) => {
      if (injection.staleRemoveFailure && String(args[0]).endsWith(".sock"))
        throw new Error("injected stale socket removal failure");
      return actual.rm(...args);
    },
    rmdir: async (...args: Parameters<typeof actual.rmdir>) => {
      if (injection.recoveryRemoveFailures > 0) {
        injection.recoveryRemoveFailures -= 1;
        throw new Error("injected recovery removal failure");
      }
      return actual.rmdir(...args);
    },
    open: async (...args: Parameters<typeof actual.open>) => {
      const handle = await actual.open(...args);
      if (args[0] !== injection.directory) return handle;
      const close = handle.close.bind(handle);
      vi.spyOn(handle, "close").mockImplementation(async () => {
        injection.closeCalls += 1;
        if (injection.closeCalls === 1) {
          if (injection.invalidateOnClose) await close();
          throw new Error("injected directory close failure");
        }
        await close();
      });
      if (injection.admission !== "accepted") {
        const stat = handle.stat.bind(handle);
        vi.spyOn(handle, "stat").mockImplementation(async () => {
          if (injection.admission === "access_denied")
            throw Object.assign(new Error("denied"), { code: "EACCES" });
          const observed = await stat();
          observed.isDirectory = () => false;
          return observed;
        });
      }
      return handle;
    },
  };
});

const { acquireOwnedLease } = await import("./OwnedLease.js");
describe.skipIf(process.platform === "win32")(
  "accepted lease connections",
  () => {
    it.each([false, true])(
      "joins release callers for a held peer after failed close=%s",
      async (failClose) => {
        const directory = await createTestTempDirectory("rea-peer-");
        const input = {
          identity: { test: "held-peer" },
          directory,
          runId: "held-peer",
          failure: (failure: { kind: string }) => new Error(failure.kind),
        };
        const acquired = await acquireOwnedLease(input);
        if (!acquired.acquired) throw new Error("expected acquired lease");
        onTestFinished(() => acquired.lease.release());
        const contender = await acquireOwnedLease({
          ...input,
          runId: "contender",
        });
        expect(contender).toEqual({
          acquired: false,
          owner: { runId: input.runId, processId: process.pid },
        });
        const peer = createConnection({
          path: acquired.lease.socketPath!,
          allowHalfOpen: true,
        });
        onTestFinished(() => {
          peer.destroy();
        });
        peer.resume();
        await new Promise<void>((resolve, reject) => {
          peer.once("end", resolve);
          peer.once("error", reject);
        });
        expect(peer.writable).toBe(true);
        const close = Server.prototype.close;
        const closeCalls = vi.spyOn(Server.prototype, "close");
        if (failClose) {
          closeCalls.mockImplementationOnce(function (this: Server, callback) {
            callback?.(new Error("injected socket close failure"));
            return this;
          });
          await expect(acquired.lease.release()).rejects.toThrow(
            "injected socket close failure",
          );
        }
        const leaseClose = phaseGate();
        closeCalls.mockImplementationOnce(function (this: Server, callback) {
          return close.call(this, (cause) => {
            void leaseClose.hold().then(() => callback?.(cause));
          });
        });
        let settled = 0;
        const first = acquired.lease.release().then(() => {
          settled += 1;
        });
        let second: Promise<void> | undefined;
        try {
          await leaseClose.reached(first, "lease close of held peer");
          second = acquired.lease.release().then(() => {
            settled += 1;
          });
          await new Promise<void>((resolve) => setImmediate(resolve));
          expect(settled).toBe(0);
          expect(closeCalls).toHaveBeenCalledTimes(failClose ? 2 : 1);
        } finally {
          leaseClose.release();
          peer.destroy();
          await Promise.allSettled([
            first,
            ...(second === undefined ? [] : [second]),
          ]);
        }
        await first;
        await second;
        const next = await acquireOwnedLease(input);
        expect(next.acquired).toBe(true);
        if (next.acquired) await next.lease.release();
      },
    );
  },
);

describe.skipIf(process.platform === "win32")(
  "an owner that accepts and does not answer",
  () => {
    const silentOwner = async () => {
      const directory = await createTestTempDirectory("rea-silent-owner-");
      const identity = { test: "silent-owner" };
      const socketPath = join(
        directory,
        `${sha256Hex(JSON.stringify(identity)).slice(0, 32)}.sock`,
      );
      const server = createServer((socket) => {
        socket.resume();
      });
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(socketPath, () => resolve());
      });
      onTestFinished(
        () =>
          new Promise<void>((resolve) => {
            server.close(() => resolve());
          }),
      );
      return { directory, identity };
    };

    it("stops when the caller budget is shorter than the owner-response timeout", async () => {
      const { directory, identity } = await silentOwner();
      const started = performance.now();
      const reasons: string[] = [];
      await expect(
        acquireOwnedLease({
          identity,
          directory,
          runId: "contender",
          probe: { timeoutMs: 40 },
          failure: (reason) => {
            if (reason.kind === "owner_unverified") reasons.push(reason.reason);
            return new Error(reason.kind);
          },
        }),
      ).rejects.toThrow("owner_unverified");
      expect(performance.now() - started).toBeLessThan(220);
      expect(reasons).toEqual(["owner response timed out"]);
    });

    it("stops when the caller aborts the probe", async () => {
      const { directory, identity } = await silentOwner();
      const controller = new AbortController();
      const started = performance.now();
      const pending = acquireOwnedLease({
        identity,
        directory,
        runId: "contender",
        probe: { signal: controller.signal },
        failure: (reason) => new Error(reason.kind),
      });
      setTimeout(() => controller.abort(), 30);
      await expect(pending).rejects.toThrow("owner_unverified");
      expect(performance.now() - started).toBeLessThan(220);
    });
  },
);
