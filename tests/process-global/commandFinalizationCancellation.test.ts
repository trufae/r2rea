import { createCommandCli } from "../support/cli/commandCli.js";
import { readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { afterEach, expect, it, vi } from "vitest";

import * as analysisViewService from "../../src/application/analysisView/AnalysisViewService.js";
import * as evidenceInputResolver from "../../src/application/EvidenceInputResolver.js";
import { registerAnalysisViewCommands } from "../../src/cli/analysisViewCommands.js";
import * as analysisView from "../../src/domain/analysisView/analysisView.js";
import { parseEvidence } from "../../src/domain/evidence.js";
import { createEvidenceBundle } from "../../src/domain/evidenceBundle.js";
import { OwnedFileHandle } from "../../src/filesystem/OwnedFileHandle.js";
import { silentLogger } from "../../src/logger.js";
import { analysisViewNativeEvidence } from "../fixtures/analysisView.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const host = vi.hoisted(() => ({
  listeners: new Map<string, () => void>(),
  get exitCode() {
    return process.exitCode;
  },
  set exitCode(value: typeof process.exitCode) {
    process.exitCode = value;
  },
  on(signal: string, listener: () => void) {
    this.listeners.set(signal, listener);
  },
  off(signal: string, listener: () => void) {
    if (this.listeners.get(signal) === listener) this.listeners.delete(signal);
  },
}));

vi.mock("../../src/cli/commandCancellation.js", async (importOriginal) => {
  const original =
    await importOriginal<
      typeof import("../../src/cli/commandCancellation.js")
    >();
  return {
    ...original,
    withCommandCancellation: <Value>(
      operation: (signal: AbortSignal) => Promise<Value>,
    ) => original.withCommandCancellation(operation, host),
  };
});

afterEach(() => {
  vi.restoreAllMocks();
  host.listeners.clear();
});

const referenceViewEvidence = async (
  request: Parameters<typeof analysisViewService.inspectAnalysisView>[0],
  evidenceBundlePath: string,
  phase: string,
) => {
  if (phase !== "projection") return undefined;
  const result = await analysisViewService.inspectAnalysisView(
    request,
    undefined,
    { evidenceBundlePath },
  );
  if (!result.ok) throw new Error("Expected completed reference Evidence");
  return result.value;
};

type PreparedView = ReturnType<
  typeof analysisView.prepareAnalysisViewProjection
>;

const expectRetainedProjection = (
  observation: unknown,
  reference: Awaited<ReturnType<typeof referenceViewEvidence>>,
  projected: ReturnType<PreparedView["project"]> | undefined,
  parent: ReturnType<typeof analysisViewNativeEvidence>,
) => {
  if (!projected?.ok || reference === undefined)
    throw new Error("Expected a completed page and reference Evidence");
  const partial = parseEvidence(observation);
  expect(partial).toEqual(reference);
  expect(partial.normalized_result).toEqual(projected.value);
  expect(partial).toMatchObject({
    operation: "inspect_analysis_view",
    evidence_links: [parent.evidence_id],
    subject: parent.subject,
  });
};

it.each([
  ["bundle", "control", "close"],
  ["bundle", "SIGINT", "close"],
  ["bundle", "SIGTERM", "close"],
  ["evidence-file", "control", "close"],
  ["evidence-file", "SIGINT", "close"],
  ["evidence-file", "SIGTERM", "close"],
  ["request-file", "control", "close"],
  ["request-file", "SIGINT", "close"],
  ["request-file", "SIGTERM", "close"],
  ["bundle", "SIGINT", "authentication"],
  ["bundle", "SIGTERM", "authentication"],
  ["bundle", "SIGINT", "projection"],
  ["bundle", "SIGTERM", "projection"],
  ["bundle", "SIGINT", "authentication-failure"],
  ["bundle", "SIGTERM", "source-resolution-failure"],
] as const)(
  "preserves the analysis-view result and exit status for %s: %s during %s",
  async (source, signal, phase) => {
    const root = await createTestTempDirectory("rea-analysis-view-signal-");
    const parent = analysisViewNativeEvidence();
    const filename = `${source}.json`;
    const path = join(root, filename);
    const request = {
      source:
        source === "bundle"
          ? {
              kind: "retained-evidence",
              evidence_id:
                phase === "source-resolution-failure"
                  ? `ev_${"f".repeat(64)}`
                  : parent.evidence_id,
            }
          : source === "evidence-file"
            ? { kind: "evidence-file", path }
            : { kind: "inline", evidence: parent },
      view: { kind: "summary" },
    };
    await writeFile(
      path,
      JSON.stringify(
        source === "bundle"
          ? {
              ...createEvidenceBundle([parent]),
              ...(phase === "authentication-failure"
                ? { records: [{ ...parent, normalized_result: "altered" }] }
                : {}),
            }
          : source === "evidence-file"
            ? parent
            : request,
      ),
    );
    let interruptHandled = false;
    let pendingInterrupt: Promise<void> | undefined;
    const interrupt = () => {
      const listener = host.listeners.get(signal);
      interruptHandled = listener !== undefined;
      listener?.();
    };
    const queueInterrupt = () => {
      pendingInterrupt = new Promise((resolve) => {
        setImmediate(() => {
          interrupt();
          resolve();
        });
      });
    };
    const expectedProjection = await referenceViewEvidence(
      request,
      path,
      phase,
    );
    // Intercept the prepared owner, whose project method keeps its admission
    // budget and calls the domain projector lexically rather than by export.
    const originalPrepare = analysisView.prepareAnalysisViewProjection;
    let projected: ReturnType<PreparedView["project"]> | undefined;
    const project = vi
      .fn<(parent: Parameters<PreparedView["project"]>[0]) => void>()
      .mockName("preparedProjection.project");
    vi.spyOn(analysisView, "prepareAnalysisViewProjection").mockImplementation(
      (...args) => {
        const projection = originalPrepare(...args);
        const originalProject = projection.project;
        vi.spyOn(projection, "project").mockImplementation(
          (parent, pageBytes) => {
            project(parent);
            projected = originalProject.call(projection, parent, pageBytes);
            if (phase === "projection") queueInterrupt();
            return projected;
          },
        );
        return projection;
      },
    );
    const originalResolve = evidenceInputResolver.resolveEvidenceInput;
    const resolve = vi
      .spyOn(evidenceInputResolver, "resolveEvidenceInput")
      .mockImplementation((...args) => {
        const resolved = originalResolve(...args);
        if (phase === "source-resolution-failure") queueInterrupt();
        return resolved;
      });
    const originalClose = OwnedFileHandle.prototype.close;
    const close = vi
      .spyOn(OwnedFileHandle.prototype, "close")
      .mockImplementation(async function (this: OwnedFileHandle) {
        await originalClose.call(this);
        expect(this.handle.fd).toBe(-1);
        if (signal !== "control" && phase === "close") interrupt();
        if (phase.startsWith("authentication")) queueInterrupt();
      });
    const cli = createCommandCli();
    registerAnalysisViewCommands(cli, silentLogger);
    let output = "";
    const previousExitCode = process.exitCode;
    try {
      process.exitCode = undefined;
      await cli.serve(
        [
          "inspect-analysis-view",
          source === "request-file" ? path : JSON.stringify(request),
          ...(source === "bundle" ? ["--evidence-bundle", path] : []),
          "--json",
        ],
        {
          stdout: (part) => {
            output += part;
          },
          exit: () => {},
        },
      );
      expect(close).toHaveBeenCalledOnce();
      expect(host.listeners.size).toBe(0);
      expect(await readdir(root)).toEqual([filename]);
      const result = JSON.parse(output);
      expect(result).toMatchObject(
        signal === "control"
          ? { operation: "inspect_analysis_view" }
          : {
              // A missing source is the caller's selection; a failed
              // authentication is altered Evidence.
              code:
                phase === "source-resolution-failure"
                  ? "invalid_request"
                  : phase.endsWith("failure")
                    ? "evidence_integrity_mismatch"
                    : "cancelled",
            },
      );
      expect(process.exitCode ?? 0).toBe(
        signal === "SIGINT" ? 130 : signal === "SIGTERM" ? 143 : 0,
      );
      if (signal !== "control") expect(interruptHandled).toBe(true);
      expect(project).toHaveBeenCalledTimes(
        Number(signal === "control" || phase === "projection"),
      );
      if (phase.startsWith("authentication"))
        expect(resolve).not.toHaveBeenCalled();
      if (phase === "projection" || phase === "source-resolution-failure")
        expect(resolve).toHaveBeenCalledOnce();
      if (phase === "projection") {
        expectRetainedProjection(
          result.details.partial_observation,
          expectedProjection,
          projected,
          parent,
        );
      }
    } finally {
      await pendingInterrupt;
      process.exitCode = previousExitCode;
    }
  },
);
