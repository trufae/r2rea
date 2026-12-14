import { constants } from "node:fs";
import { link, mkdtemp, open, realpath } from "node:fs/promises";
import { basename, dirname, join, sep } from "node:path";
import { analysisErrorWithCleanupDependencies } from "../domain/analysisErrorCleanup.js";
import {
  AnalysisInputError,
  AnalysisOutputError,
  cancelledBy,
} from "../domain/analysisErrorCore.js";
import { ProviderCleanupError } from "../domain/providerCleanupError.js";
import { err, ok } from "../domain/result.js";
import { OwnedFileHandle } from "../filesystem/OwnedFileHandle.js";
import { OwnedStagedOutput } from "../filesystem/OwnedStagedOutput.js";
import { absoluteCallerPath } from "../filesystem/callerPath.js";
import { reportedSystemCode } from "../kernel/reportedSystemCode.js";
import {
  AnalysisCleanupLease,
  AnalysisCleanupLeaseGroup,
  type ArtifactResourceScope,
} from "../resources/index.js";
import type { Radare2SessionManager } from "./Radare2SessionManager.js";

/** Quote a single path argument for the radare2 command parser. */
export const radare2ProjectCommand = (
  action: "save" | "load",
  path: string,
): string => {
  const resolved = absoluteCallerPath(path);
  if (/[\r\n]/u.test(resolved) || resolved.includes("\0")) {
    throw new AnalysisInputError(
      action === "load" ? "start_radare2_session" : "save_radare2_project",
      { userMessage: "A radare2 project path must fit on one command line." },
    );
  }
  return `prj ${action} "${resolved.replace(/[\\`"$]/gu, "\\$&")}"`;
};

export const radare2ProjectCommandSucceeded = (
  result: Awaited<ReturnType<Radare2SessionManager["execute"]>>,
): boolean =>
  result.ok &&
  result.value.result.completion_status === "complete" &&
  !result.value.result.command_error &&
  !result.value.result.command_logs.some(({ type }) =>
    /^(error|fatal)$/iu.test(type),
  );

const operation = "save_radare2_project";

const adoptProjectFile = async (output: OwnedStagedOutput, staged: string) => {
  try {
    const handle = new OwnedFileHandle(
      await open(
        staged,
        constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
      ),
    );
    output.setFile(handle);
    return handle;
  } catch (cause) {
    if (reportedSystemCode(cause) !== "ENOENT") throw cause;
    return undefined;
  }
};

const publishProject = async (
  execute: (command: string) => ReturnType<Radare2SessionManager["execute"]>,
  output: OwnedStagedOutput,
  destination: string,
  path: string,
  signal?: AbortSignal,
) => {
  const staged = join(output.directory, "content");
  try {
    const result = await execute(radare2ProjectCommand("save", staged));
    // A producer that could not be stopped may still write the staged name.
    // Wait for that engine's cleanup before acquiring or removing its output.
    if (!result.ok && result.error.cleanupIncomplete) return result;
    const handle = await adoptProjectFile(output, staged);
    if (!result.ok) return result;
    if (!radare2ProjectCommandSucceeded(result) || handle === undefined) {
      return err(
        new AnalysisOutputError(
          operation,
          "radare2 did not write a project. Check that the selected build supports prj save.",
          { partialObservation: result.value.evidence },
        ),
      );
    }
    const header = Buffer.alloc(8);
    const { bytesRead } = await handle.handle.read(header, 0, header.length, 0);
    if (
      bytesRead !== header.length ||
      header.toString("ascii", 0, 4) !== "RPRJ"
    ) {
      return err(
        new AnalysisOutputError(
          operation,
          "The saved file has no native radare2 project header.",
          { partialObservation: result.value.evidence },
        ),
      );
    }
    await handle.handle.chmod(0o600);
    await output.assertReadyForPublication(staged);
    if (signal?.aborted) return err(cancelledBy(operation, signal));
    // Link on the destination filesystem to publish a complete file exclusively.
    await link(staged, join(dirname(output.directory), basename(destination)));
    return ok({ path, resolved_path: destination, format: "rprj" as const });
  } catch (cause) {
    return err(
      new AnalysisOutputError(
        operation,
        reportedSystemCode(cause) === "EEXIST"
          ? "The project destination already exists. Choose a new filename."
          : "Could not save the selected radare2 project.",
        { cause },
      ),
    );
  }
};

export const saveRadare2Project = async (
  resources: ArtifactResourceScope,
  execute: (command: string) => ReturnType<Radare2SessionManager["execute"]>,
  path: string,
  signal?: AbortSignal,
) => {
  if (signal?.aborted) return err(cancelledBy(operation, signal));
  const destination = absoluteCallerPath(path);
  if (destination.endsWith(sep))
    return err(
      new AnalysisInputError(operation, {
        userMessage: "Select a project filename.",
      }),
    );

  let directory: string;
  try {
    const parent = await realpath(dirname(destination));
    directory = await mkdtemp(join(parent, ".r2rea-project-"));
  } catch (cause) {
    return err(
      new AnalysisOutputError(
        operation,
        "Could not stage the project beside its destination.",
        { cause },
      ),
    );
  }
  const output = await OwnedStagedOutput.create(directory);
  const saved = await publishProject(
    execute,
    output,
    destination,
    path,
    signal,
  );
  if (!saved.ok && saved.error.cleanupIncomplete) {
    const primary = saved.error;
    let adopted = false;
    const lease = new AnalysisCleanupLease(async () => {
      if (primary.cleanupIncomplete) throw primary;
      if (!adopted) {
        await adoptProjectFile(output, join(directory, "content"));
        adopted = true;
      }
      await output.close();
    }, [directory]);
    resources.retain({ kind: "lease", resource: directory, lease });
    const cleanup = new ProviderCleanupError(
      "radare2",
      [directory],
      { path },
      { operation },
    );
    new AnalysisCleanupLeaseGroup(cleanup, [lease]);
    return err(
      analysisErrorWithCleanupDependencies(primary, cleanup, operation),
    );
  }
  const cleaned = await resources.release({
    kind: "staged-output",
    resource: directory,
    output,
  });
  if (cleaned.kind === "released") return saved;
  const cleanup = new ProviderCleanupError(
    "radare2",
    [directory],
    {
      path,
      published: saved.ok,
    },
    { operation, cause: cleaned.cause },
  );
  new AnalysisCleanupLeaseGroup(cleanup, [cleaned.lease]);
  return err(
    saved.ok
      ? cleanup
      : analysisErrorWithCleanupDependencies(saved.error, cleanup, operation),
  );
};
