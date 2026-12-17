import {
  artifactReadCancelledBy,
  type ArtifactFileSource,
  type ArtifactResourceScope,
} from "../resources/index.js";

/** Share one preparation while allowing another caller to retry its cancellation. */
export class ArtifactPreparation {
  #pending:
    | {
        readonly signal: AbortSignal | undefined;
        readonly promise: Promise<void>;
      }
    | undefined;

  constructor(
    private readonly prepare: (
      signal: AbortSignal | undefined,
    ) => Promise<void>,
    private readonly assertOpen: (signal: AbortSignal | undefined) => void,
  ) {}

  async run(signal: AbortSignal | undefined): Promise<void> {
    for (;;) {
      const pending = (this.#pending ??= {
        signal,
        promise: this.prepare(signal),
      });
      try {
        await pending.promise;
        return;
      } catch (cause: unknown) {
        if (this.#pending === pending) this.#pending = undefined;
        if (
          pending.signal !== signal &&
          signal?.aborted !== true &&
          artifactReadCancelledBy(cause, pending.signal)
        ) {
          this.assertOpen(signal);
          continue;
        }
        throw cause;
      }
    }
  }

  clear(): void {
    this.#pending = undefined;
  }
}

/** Each traversal rechecks the file even when its inventory was prepared earlier. */
export function artifactFilePreparation(
  scope: ArtifactResourceScope,
  source: ArtifactFileSource,
  prepare: (signal?: AbortSignal) => Promise<void>,
  assertOpen: (signal?: AbortSignal) => void,
) {
  const preparation = new ArtifactPreparation(prepare, assertOpen);
  return {
    prepareContainer: (sha256: string, signal?: AbortSignal) =>
      scope.run(() => {
        assertOpen(signal);
        return source.bindSha256(sha256, signal);
      }),
    async read(signal?: AbortSignal) {
      const file = await scope.run(async () => {
        assertOpen(signal);
        await preparation.run(signal);
        return source.read(signal);
      });
      assertOpen(signal);
      return file;
    },
  };
}
