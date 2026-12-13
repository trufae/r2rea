import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, readFile, readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, it } from "vitest";
import ts from "typescript6";
import type { validateVerifierJadxConfiguration } from "../../../scripts/lib/jadx-configuration-inspection.mjs";

import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { writeJadxJarInventory } from "../../fixtures/android/jadxJar.js";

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

it("Android verifier probes await the shared owned validation contract", async () => {
  const paths = [
    "scripts/verify/android/analysis.mjs",
    "scripts/verify/android/windows-lifecycle.mjs",
  ];
  const probes = new Set<string>();
  const violations: { path: string; reason: string }[] = [];
  for (const path of paths) {
    const source = ts.createSourceFile(
      path,
      await readFile(path, "utf8"),
      ts.ScriptTarget.Latest,
      true,
      ts.ScriptKind.JS,
    );
    const visit = (node: ts.Node): void => {
      if (
        ts.isCallExpression(node) &&
        ts.isIdentifier(node.expression) &&
        [
          "validateJadxConfiguration",
          "validateVerifierJadxConfiguration",
        ].includes(node.expression.text)
      ) {
        probes.add(path);
        if (!ts.isAwaitExpression(node.parent))
          violations.push({ path, reason: "validation was not awaited" });
        if (node.expression.text !== "validateVerifierJadxConfiguration")
          violations.push({ path, reason: "validation has no cleanup owner" });
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  expect([...probes].sort()).toEqual(paths.toSorted());
  expect(violations).toEqual([]);
});

it
  .skipIf(process.platform === "win32")
  .each(["clean", "retry-close", "retained-close"])(
  "owns Android verifier prerequisite finalization: %s",
  async (mode) => {
    const root = await createTestTempDirectory("rea-verifier-jadx-owner-");
    const jar = join(root, "engine.jar");
    await writeJadxJarInventory(jar);
    const java = join(root, "java");
    await writeFile(
      java,
      "#!/bin/sh\nprintf 'java.base@21\\njdk.compiler@21\\n'\n",
    );
    await chmod(java, 0o700);
    const configuration = {
      java,
      jar,
      jvmArguments: [],
    } satisfies Parameters<typeof validateVerifierJadxConfiguration>[0];
    const script = String.raw`
    import assert from 'node:assert/strict';
    import fs from 'node:fs';
    import { syncBuiltinESMExports } from 'node:module';
    import { validateVerifierJadxConfiguration } from ${JSON.stringify(new URL("../../../scripts/lib/jadx-configuration-inspection.mjs", import.meta.url).href)};
    import { OwnedFileHandle } from ${JSON.stringify(new URL("../../../dist/filesystem/OwnedFileHandle.js", import.meta.url).href)};
    import { ArtifactResourceRetryFailure } from ${JSON.stringify(new URL("../../../dist/resources/ArtifactResourceScope.js", import.meta.url).href)};
    const [serializedConfiguration, mode] = process.argv.slice(1);
    const configuration = JSON.parse(serializedConfiguration);
    const handles = new Set();
    const originalOpen = fs.promises.open;
    fs.promises.open = async (...args) => {
      const handle = await originalOpen(...args);
      if (args[0] === configuration.jar) handles.add(handle);
      return handle;
    };
    syncBuiltinESMExports();
    let attempts = 0, denied = true;
    const originalClose = OwnedFileHandle.prototype.close;
    OwnedFileHandle.prototype.close = async function () {
      if (!handles.has(this.handle)) return originalClose.call(this);
      attempts++;
      if ((mode === 'retry-close' && attempts === 1) || (mode === 'retained-close' && denied)) throw new Error('controlled archive close refusal');
      return originalClose.call(this);
    };
    let failure;
    try {
      await validateVerifierJadxConfiguration(configuration, process.env, 'inspect_android_package');
    } catch (cause) { failure = cause; }
    try {
      if (mode === 'clean') { assert.equal(failure, undefined); assert.equal(attempts, 1); }
      else if (mode === 'retry-close') {
        assert.ok(failure); assert.ok(attempts >= 2);
        assert.ok(!(failure instanceof AggregateError), 'Successful retry reported unresolved cleanup');
      } else {
        assert.ok(failure instanceof AggregateError);
        assert.equal(failure.errors.length, 2, 'Primary and cleanup failures must both survive');
        const cleanup = failure.errors.find(error => error instanceof ArtifactResourceRetryFailure);
        assert.ok(cleanup); assert.ok(cleanup.cleanupLeases.length > 0);
        denied = false;
        for (const lease of cleanup.cleanupLeases) await lease.release();
      }
      assert.equal(handles.size, 1);
      for (const handle of handles) assert.equal(handle.fd, -1);
      console.log(JSON.stringify({ mode, verified: true }));
    } finally {
      denied = false;
      OwnedFileHandle.prototype.close = originalClose;
      fs.promises.open = originalOpen;
      syncBuiltinESMExports();
      for (const handle of handles) await handle.close();
    }
  `;
    const result = spawnSync(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        script,
        JSON.stringify(configuration),
        mode,
      ],
      { encoding: "utf8", timeout: 15_000 },
    );
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(JSON.parse(result.stdout.trim())).toEqual({ mode, verified: true });
  },
);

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
      ? "requires REA_BINWALK_COMMAND"
      : "requires Linux",
  );
  expect(result.stderr).not.toContain("does not provide an export");
});
