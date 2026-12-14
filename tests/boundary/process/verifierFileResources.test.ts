import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, it } from "vitest";

import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

it("retains an undefined verifier failure alongside real descriptor cleanup and retries its exact owner", async () => {
  const directory = await createTestTempDirectory("rea-verifier-undefined-");
  const path = join(directory, "retained.bin");
  const peerPath = join(directory, "released.bin");
  await writeFile(path, "retained verifier input");
  await writeFile(peerPath, "independent verifier input");
  const script = String.raw`
    import assert from 'node:assert/strict';
    import { open } from 'node:fs/promises';
    import { withVerifierResourceOwner } from ${JSON.stringify(new URL("../../../scripts/lib/verifier-file-resources.mjs", import.meta.url).href)};
    import { ArtifactResourceRetryFailure } from ${JSON.stringify(new URL("../../../dist/resources/ArtifactResourceScope.js", import.meta.url).href)};
    const [path, peerPath] = process.argv.slice(1);
    const retained = await open(path, 'r');
    const closeRetained = retained.close.bind(retained);
    let peer;
    let closePeer;
    let denied = true;
    let retainedAttempts = 0;
    let peerAttempts = 0;
    const cleanupFailure = new Error('controlled retained descriptor close denial');
    try {
      peer = await open(peerPath, 'r');
      closePeer = peer.close.bind(peer);
      retained.close = async () => {
        retainedAttempts++;
        if (denied) throw cleanupFailure;
        await closeRetained();
      };
      peer.close = async () => {
        peerAttempts++;
        await closePeer();
      };
      const descriptor = retained.fd;
      const outcome = await withVerifierResourceOwner(async (owner) => {
        owner.retain(retained, path);
        owner.retain(peer, peerPath);
        assert.equal(await retained.readFile('utf8'), 'retained verifier input');
        assert.equal(await peer.readFile('utf8'), 'independent verifier input');
        throw undefined;
      }).then(
        value => ({ status: 'fulfilled', value }),
        reason => ({ status: 'rejected', reason }),
      );
      assert.equal(outcome.status, 'rejected');
      const error = outcome.reason;
      assert.ok(error instanceof AggregateError);
      assert.equal(error.errors.length, 2, 'Undefined primary and descriptor cleanup must both survive');
      assert.equal(error.errors[0], undefined);
      assert.ok(Object.hasOwn(error, 'cause'));
      assert.equal(error.cause, undefined);
      const cleanup = error.errors[1];
      assert.ok(cleanup instanceof ArtifactResourceRetryFailure);
      assert.deepEqual(cleanup.cleanup.resources, [path]);
      assert.ok(cleanup.cause instanceof AggregateError);
      assert.deepEqual(cleanup.cause.errors, [cleanupFailure]);
      assert.equal(retained.fd, descriptor);
      assert.ok(descriptor >= 0);
      assert.equal(peer.fd, -1);
      assert.equal(retainedAttempts, 1);
      assert.equal(peerAttempts, 1);
      assert.equal(cleanup.cleanupLeases.length, 1);
      denied = false;
      for (const lease of cleanup.cleanupLeases) await lease.release();
      assert.equal(retained.fd, -1);
      assert.equal(retainedAttempts, 2);
      assert.equal(peerAttempts, 1);
      console.log(JSON.stringify({ primaryRetained: true, descriptorRetried: true, peerClosedOnce: true }));
    } finally {
      denied = false;
      await closeRetained();
      await closePeer?.();
    }
  `;
  const result = spawnSync(
    process.execPath,
    ["--input-type=module", "-e", script, path, peerPath],
    { encoding: "utf8", timeout: 10_000 },
  );
  expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
  expect(JSON.parse(result.stdout.trim())).toEqual({
    primaryRetained: true,
    descriptorRetried: true,
    peerClosedOnce: true,
  });
});

it("retains and retries the exact descriptor after a verifier hash close failure", async () => {
  const directory = await createTestTempDirectory("rea-verifier-file-");
  const path = join(directory, "input.bin");
  const bytes = Buffer.from("owned verifier fixture");
  await writeFile(path, bytes);
  const script = `
    import { ArtifactResourceScope } from ${JSON.stringify(new URL("../../../dist/resources/ArtifactResourceScope.js", import.meta.url).href)};
    import { OwnedFileHandle } from ${JSON.stringify(new URL("../../../dist/filesystem/OwnedFileHandle.js", import.meta.url).href)};
    import { hashVerifierFile } from ${JSON.stringify(new URL("../../../scripts/lib/verifier-file-resources.mjs", import.meta.url).href)};
    const path = process.argv[1];
    const resources = new ArtifactResourceScope();
    const originalClose = OwnedFileHandle.prototype.close;
    let attempts = 0;
    OwnedFileHandle.prototype.close = async function () {
      attempts += 1;
      if (attempts === 1) throw new Error("fixture close failure");
      return originalClose.call(this);
    };
    let failure;
    try { await hashVerifierFile(path, resources); } catch (cause) { failure = cause; }
    try {
      if (failure?.outcome?.kind !== "completed" || failure.retention?.kind !== "callback_returned") throw new Error("Completed hash was not retained");
      if (failure.outcome.value.sha256 !== process.env.EXPECTED_SHA256) throw new Error("Completed digest was lost");
      if (!resources.hasPending) throw new Error("Failed descriptor was not retained");
    } finally {
      await resources.close();
    }
    if (attempts !== 2 || resources.hasPending) throw new Error("Exact descriptor did not close on retry");
    console.log(JSON.stringify({ attempts, retained: true, retried: true }));
  `;
  const result = spawnSync(
    process.execPath,
    ["--input-type=module", "-e", script, path],
    {
      encoding: "utf8",
      env: {
        ...process.env,
        EXPECTED_SHA256: createHash("sha256").update(bytes).digest("hex"),
      },
    },
  );
  expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
  expect(JSON.parse(result.stdout.trim())).toEqual({
    attempts: 2,
    retained: true,
    retried: true,
  });
});

it("hashes and closes a clean verifier input", async () => {
  const directory = await createTestTempDirectory("rea-verifier-file-");
  const path = join(directory, "input.bin");
  const bytes = Buffer.from("clean verifier fixture");
  await writeFile(path, bytes);
  const script = `
    import { ArtifactResourceScope } from ${JSON.stringify(new URL("../../../dist/resources/ArtifactResourceScope.js", import.meta.url).href)};
    import { hashVerifierFile } from ${JSON.stringify(new URL("../../../scripts/lib/verifier-file-resources.mjs", import.meta.url).href)};
    const resources = new ArtifactResourceScope();
    const identity = await hashVerifierFile(process.argv[1], resources);
    await resources.close();
    console.log(JSON.stringify(identity));
  `;
  const result = spawnSync(
    process.execPath,
    ["--input-type=module", "-e", script, path],
    {
      encoding: "utf8",
    },
  );
  expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
  expect(JSON.parse(result.stdout.trim())).toEqual({
    bytes: bytes.length,
    sha256: createHash("sha256")
      .update(await readFile(path))
      .digest("hex"),
  });
});

it("firmware verifier loads its current hash API before reporting unavailable prerequisites", () => {
  const result = spawnSync(
    process.execPath,
    ["scripts/verify/firmware/analysis.mjs"],
    {
      encoding: "utf8",
      timeout: 10_000,
      env: { PATH: process.env.PATH ?? "" },
    },
  );
  expect(result.status).toBe(1);
  expect(result.stderr).toContain(
    process.platform === "linux"
      ? "requires REA_UNBLOB_COMMAND"
      : "requires Linux",
  );
  expect(result.stderr).not.toContain("does not provide an export");
});
