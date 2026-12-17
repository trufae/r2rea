// @ts-check
import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import assert from "node:assert/strict";

import { inspectManagedArtifactBytes } from "#dist/dotnet/ManagedArtifactInspector.js";
import { inspectManagedMembersBytes } from "#dist/dotnet/ManagedMemberInspector.js";
import { verifyManagedAppManifest } from "./manifest.mjs";

/** @typedef {import("#dist/domain/binaryTargetTypes.js").BinaryTarget} BinaryTarget */

/**
 * A source-owned managed fixture written into the verifier workspace.
 * @typedef {{
 *   readonly bytes: Buffer;
 *   readonly path: string;
 *   readonly target: BinaryTarget;
 * }} ManagedOracleFixture
 */

/**
 * What the oracles need from the conformance support.
 * @typedef {{
 *   readonly workspace: string;
 *   readonly defaultIlBody: Buffer;
 *   readonly fixture: (
 *     name: string,
 *     options: { readonly methodName: string; readonly ilBody?: Buffer },
 *   ) => Promise<ManagedOracleFixture>;
 *   readonly sha256: (bytes: Buffer) => string;
 * }} ManagedOracleContext
 */

/** @typedef {ManagedOracleContext & { readonly verifyManagedAppManifest: typeof verifyManagedAppManifest }} ManagedOracleSupport */

/** @param {ManagedOracleContext} context */
export const createManagedConformanceOracleSupport = (context) => {
  const support = { ...context, verifyManagedAppManifest };
  return {
    runManagedAppManifestSelfTest: () => runManagedAppManifestSelfTest(support),
    runOptionalManagedAppManifest: () => runOptionalManagedAppManifest(support),
  };
};

/** @param {ManagedOracleSupport} context */
async function runManagedAppManifestSelfTest(context) {
  const sample = await context.fixture("manifest-self-test.exe", {
    methodName: "PinnedSemanticSlice",
    ilBody: context.defaultIlBody,
  });
  const artifact = inspectManagedArtifactBytes(sample.bytes, sample.target);
  const members = inspectManagedMembersBytes(sample.bytes, sample.target);
  const method = members.methods[0];
  assert.ok(method);
  const manifest = {
    label: "source-owned manifest verifier self-test",
    target: {
      path: sample.path,
      sha256: sample.target.sha256,
      mvid: artifact.module?.mvid,
      assembly_name: artifact.assembly?.name,
      runtime_family: artifact.classification.runtime_family,
      managed_architecture: artifact.classification.managed_architecture,
    },
    methods: [
      {
        label: "pinned-semantic-slice",
        token: method.token,
        signature_sha256: method.signature.raw_sha256,
        il_size: method.body.il_size,
        il_sha256: method.body.il_sha256,
        normalized_il_sha256: method.body.normalized_il_sha256,
      },
    ],
    application_graph: {
      expected_node_kinds: [
        "artifact",
        "managed-assembly",
        "managed-module",
        "managed-type",
        "managed-method",
      ],
      feature_traces: [
        {
          label: "trace pinned method by name",
          method_token: method.token,
          seed: "PinnedSemanticSlice",
          match: "exact",
          min_matched_seeds: 1,
        },
      ],
    },
  };
  const manifestPath = join(
    context.workspace,
    "source-owned-managed-app-manifest.json",
  );
  const summary = await context.verifyManagedAppManifest(
    manifest,
    manifestPath,
  );
  const rejectedMismatches = await verifyManifestRejections(
    context,
    manifest,
    manifestPath,
  );
  return {
    verified: true,
    rejected_mismatches: rejectedMismatches,
    assertions: summary.assertions,
    methods: summary.methods.length,
    applicationGraph: summary.application_graph ?? null,
    target: summary.target,
  };
}

/**
 * Each authored mismatch must be refused by the manifest verifier.
 * @param {ManagedOracleSupport} context
 * @param {object} manifest A manifest the verifier accepts.
 * @param {string} manifestPath
 */
async function verifyManifestRejections(context, manifest, manifestPath) {
  const refusals = [
    {
      label: "target sha256",
      owner: ["target"],
      key: "sha256",
      wrong: "0".repeat(64),
      expected: /target sha256 mismatch/u,
    },
    {
      label: "method token",
      owner: ["methods", 0],
      key: "token",
      wrong: "0x0600ffff",
      expected: /method 0x0600ffff was not returned/u,
    },
    {
      label: "signature sha256",
      owner: ["methods", 0],
      key: "signature_sha256",
      wrong: "0".repeat(64),
      expected: /signature sha256 mismatch/u,
    },
    {
      label: "IL size",
      owner: ["methods", 0],
      key: "il_size",
      wrong: 999,
      expected: /IL size mismatch/u,
    },
    {
      label: "IL sha256",
      owner: ["methods", 0],
      key: "il_sha256",
      wrong: "0".repeat(64),
      expected: /IL sha256 mismatch/u,
    },
    {
      label: "normalized IL sha256",
      owner: ["methods", 0],
      key: "normalized_il_sha256",
      wrong: "0".repeat(64),
      expected: /normalized IL sha256 mismatch/u,
    },
  ];
  for (const { label, owner: ownerPath, key, wrong, expected } of refusals) {
    const rejected = structuredClone(manifest);
    const owner = manifestField(rejected, ownerPath);
    assert.notEqual(
      owner[key],
      wrong,
      `${label} control must differ from the valid manifest`,
    );
    owner[key] = wrong;
    await assert.rejects(
      () => context.verifyManagedAppManifest(rejected, manifestPath),
      expected,
      `Manifest verifier accepted an authored wrong ${label}`,
    );
  }
  return refusals.map(({ label }) => label);
}

/**
 * The object or array at `path` inside a manifest.
 * @param {unknown} manifest
 * @param {readonly (string | number)[]} path
 */
function manifestField(manifest, path) {
  let field = manifest;
  for (const key of path) field = manifestObject(field, path)[key];
  return manifestObject(field, path);
}

/**
 * @param {unknown} value
 * @param {readonly (string | number)[]} path
 * @returns {Record<string | number, unknown>}
 */
function manifestObject(value, path) {
  assert.ok(
    typeof value === "object" && value !== null,
    `manifest has no object at ${path.join(".")}`,
  );
  return /** @type {Record<string | number, unknown>} */ (value);
}

/** @param {ManagedOracleSupport} context */
async function runOptionalManagedAppManifest(context) {
  const manifestPath = process.env.REA_MANAGED_APP_MANIFEST_PATH;
  if (manifestPath === undefined) return null;
  if (manifestPath.trim().length === 0)
    throw new Error("REA_MANAGED_APP_MANIFEST_PATH is set but empty");
  const resolvedManifestPath = resolve(process.cwd(), manifestPath);
  const text = await readFile(resolvedManifestPath, "utf8");
  let manifest;
  try {
    manifest = JSON.parse(text);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(
      `managed app manifest ${resolvedManifestPath} is not valid JSON: ${message}`,
    );
  }
  return {
    configured: true,
    ...(await context.verifyManagedAppManifest(manifest, resolvedManifestPath)),
  };
}
