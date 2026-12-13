import { AnalysisError } from "../domain/analysisErrorBase.js";
import {
  AnalysisCapabilityUnavailableError,
  AnalysisInputError,
  AnalysisProtocolError,
  cancelledBy,
} from "../domain/analysisErrorCore.js";
import type { AnalysisProfileCommitment } from "../domain/analysisProfile.js";
import type { BinaryTarget } from "../domain/binaryTargetTypes.js";
import type { Evidence } from "../domain/evidence.js";
import type { JsonValue } from "../domain/jsonValue.js";
import { err, ok, type Result } from "../domain/result.js";
import type {
  AnalysisClient,
  AnalysisExecution,
  AnalysisOperation,
  ExecutionOptions,
} from "../ports/AnalysisProvider.js";
import { Radare2SessionManager } from "./Radare2SessionManager.js";
import type { Radare2SearchSettings } from "./Radare2Provider.js";

import { Radare2NativeQuery } from "./Radare2NativeQuery.js";
type Observation = Result<AnalysisExecution, AnalysisError>;
type ParametersMap = Readonly<Record<string, JsonValue>>;

/** One target-bound, read-only command vocabulary with a shared r2pipe2 owner.
 * Selectors are resolved against the inventory, never sent to the command parser.
 */
export class Radare2AnalysisClient implements AnalysisClient {
  readonly #manager: Radare2SessionManager;
  #session?: string;
  #analysis?: Evidence;
  #queue: Promise<void> = Promise.resolve();
  #closed = false;

  constructor(
    private readonly target: BinaryTarget,
    environment: Readonly<NodeJS.ProcessEnv>,
    private readonly profile: AnalysisProfileCommitment | undefined,
    private readonly search: Radare2SearchSettings,
  ) {
    this.#manager = new Radare2SessionManager(environment);
  }

  execute(
    operation: AnalysisOperation,
    parameters: ParametersMap,
    options: ExecutionOptions = {},
  ): Promise<Observation> {
    const run = this.#queue.then(() =>
      this.#observe(operation, parameters, options.signal),
    );
    this.#queue = run.then(
      () => {},
      () => {},
    );
    return run;
  }

  reuseReadiness() {
    return this.#closed ||
      (this.#session !== undefined &&
        this.#manager.status(this.#session)?.state !== "ready")
      ? ("blocked" as const)
      : ("ready" as const);
  }

  async close(): Promise<Result<null, AnalysisError>> {
    this.#closed = true;
    await this.#queue;
    try {
      await this.#manager.closeAll();
      return ok(null);
    } catch (cause) {
      if (cause instanceof AggregateError) {
        const failure = cause.errors.find(
          (error: unknown) => error instanceof AnalysisError,
        );
        if (failure instanceof AnalysisError) return err(failure);
      }
      return err(
        new AnalysisProtocolError("Could not close the radare2 session.", {
          cause,
        }),
      );
    }
  }

  async #observe(
    operation: AnalysisOperation,
    parameters: ParametersMap,
    signal?: AbortSignal,
  ): Promise<Observation> {
    if (signal?.aborted) return err(cancelledBy(operation, signal));
    if (this.#closed || !this.profile)
      return err(
        new AnalysisCapabilityUnavailableError(
          "radare2",
          operation,
          "Open the binary with a resolved radare2 profile first.",
        ),
      );
    if (
      parameters.document !== undefined &&
      parameters.document !== this.target.path
    )
      return err(
        new AnalysisInputError(operation, {
          userMessage:
            "This session has one document. Omit document or use the path from list_documents.",
        }),
      );
    if (parameters.analysis !== undefined)
      return err(
        new AnalysisCapabilityUnavailableError(
          "radare2",
          operation,
          "Standalone analysis is unavailable. Omit analysis to use the current session.",
        ),
      );
    if (this.#session === undefined) {
      const started = await this.#manager.start(
        { path: this.target.path },
        signal,
      );
      if (!started.ok) return started;
      this.#session = started.value.session_id;
    }
    const session = this.#session;
    const query = new Radare2NativeQuery(operation, parameters, {
      search: this.search,
      signal,
      profile: this.profile,
      execute: (command) => this.#manager.execute(session, command, signal),
    });
    if (operation === "health")
      return query.answer({
        ready: true,
        radare2: { version: this.profile.provider.version },
      });
    if (operation === "list_documents") return query.answer([this.target.path]);
    const direct = query.inventory();
    if (direct !== undefined) return direct;
    if (this.#analysis === undefined) {
      const analysis = await query.read("aaa");
      if (!analysis.ok) return analysis;
      this.#analysis = query.sources[0]!;
    } else query.sources.push(this.#analysis);
    if (operation === "resolve_containing_procedure")
      return query.containingProcedure();
    return query.functions();
  }
}
