import { parseFunctionDossier } from "../domain/native/functionDossier.js";
import { AnalysisError } from "../domain/analysisErrorBase.js";
import { z } from "zod";
import {
  AnalysisCapabilityUnavailableError,
  AnalysisInputError,
  AnalysisProtocolError,
  cancelledBy,
} from "../domain/analysisErrorCore.js";
import type { AnalysisProfileCommitment } from "../domain/analysisProfile.js";
import {
  analysisSearchPredicate,
  analysisSearchQuerySchema,
} from "../domain/analysisSearch.js";
import type { BinaryTarget } from "../domain/binaryTargetTypes.js";
import type { Evidence } from "../domain/evidence.js";
import type { JsonValue } from "../domain/jsonValue.js";
import { err, ok, type Result } from "../domain/result.js";
import {
  createAnalysisExecution,
  type AnalysisClient,
  type AnalysisExecution,
  type AnalysisOperation,
  type ExecutionOptions,
} from "../ports/AnalysisProvider.js";
import { matchRegexValues } from "../process/RegexMatcher.js";
import {
  Radare2SessionManager,
  type Radare2CommandResult,
} from "./Radare2SessionManager.js";
import { RADARE2_PROVIDER_IDENTITY } from "./Radare2Command.js";
import type { Radare2SearchSettings } from "./Radare2Provider.js";

const address = z.number().int().nonnegative();
const functions = z.array(
  z.object({
    addr: address,
    name: z.string().min(1),
    size: address.optional(),
    nbbs: address.optional(),
    signature: z.string().optional(),
  }),
);
const segments = z
  .array(z.object({ vaddr: address, vsize: address }))
  .nonempty();
const instructionList = z.object({
  addr: address,
  ops: z
    .array(z.object({ addr: address, opcode: z.string().min(1) }))
    .nonempty(),
});
const unknownBody = {
  available: false,
  reason:
    "The radare2 function inventory reports size without complete body ranges.",
} as const;
const identity = (at: string, name: string) => ({
  address: at,
  name,
  classification: null,
  symbol: null,
  body: unknownBody,
});
const unavailable = {
  available: false,
  reason: "This radare2 query does not report this facet.",
} as const;

const strings = z.array(z.object({ vaddr: address, string: z.string() }));
const incoming = z.array(
  z.object({ from: address, type: z.string(), fcn_addr: address.optional() }),
);
const outgoing = z.array(z.object({ type: z.string(), ref: address }));
const hex = (n: number) => "0x" + n.toString(16);
const canonicalAddress = (value: unknown) =>
  typeof value === "string" && /^0x[0-9a-f]{1,16}$/iu.test(value)
    ? "0x" + BigInt(value).toString(16)
    : undefined;
type Row = { address: string; value: string };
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
    const sourceEvidence: Evidence[] = [];
    const read = async (
      command: string,
    ): Promise<Result<Radare2CommandResult, AnalysisError>> => {
      const reply = await this.#manager.execute(session, command, signal);
      if (!reply.ok) return reply;
      const { result, evidence } = reply.value;
      if (
        result.completion_status !== "complete" ||
        result.output_truncated ||
        result.output_invalid_utf8 ||
        result.command_error ||
        result.command_logs.some((log) => /^(?:error|fatal)$/iu.test(log.type))
      )
        return err(
          new AnalysisProtocolError(
            "radare2 did not complete " + command + " cleanly.",
            { partialObservation: evidence },
          ),
        );
      sourceEvidence.push(evidence);
      return ok(result);
    };
    const profile = this.profile;
    const answer = (value: unknown, limitations: string[] = []): Observation =>
      ok(
        createAnalysisExecution(value, profile.provider, {
          analysisProfile: profile,
          sourceEvidence,
          cachePolicy: "live",
          limitations,
        }),
      );
    const malformed = (command: string): Result<never, AnalysisError> =>
      err(
        new AnalysisProtocolError(
          "Unexpected or unsafe radare2 output for " + command + ".",
          {
            partialObservation: sourceEvidence[sourceEvidence.length - 1]!,
          },
        ),
      );
    if (operation === "health")
      return answer({
        ready: true,
        radare2: { version: profile.provider.version },
      });
    if (operation === "list_documents") return answer([this.target.path]);
    if (operation === "list_strings" || operation === "search_strings") {
      const output = await read("izj");
      if (!output.ok) return output;
      const parsed = strings.safeParse(output.value.parsed);
      if (!parsed.success) return malformed("izj");
      const rows = parsed.data.map((item) => ({
        address: hex(item.vaddr),
        value: item.string,
      }));
      const selected = canonicalAddress(parameters.address);
      if (parameters.address !== undefined && !selected)
        return err(new AnalysisInputError(operation));
      const matches =
        operation === "search_strings"
          ? await this.#matches(operation, rows, parameters, signal)
          : ok(
              selected ? rows.filter((row) => row.address === selected) : rows,
            );
      return matches.ok
        ? answer(matches.value, [
            "Covers the radare2 string inventory in recognized sections.",
          ])
        : matches;
    }
    if (this.#analysis === undefined) {
      const analysis = await read("aaa");
      if (!analysis.ok) return analysis;
      this.#analysis = sourceEvidence[0]!;
    } else sourceEvidence.push(this.#analysis);

    if (operation === "resolve_containing_procedure") {
      const query = canonicalAddress(parameters.address);
      if (!query) return err(new AnalysisInputError(operation));
      const info = await read("afij @ " + query);
      if (!info.ok) return info;
      const owners = functions.safeParse(info.value.parsed);
      if (!owners.success || owners.data.length > 1) return malformed("afij");
      const owner = owners.data[0];
      if (owner)
        return answer({
          query_address: query,
          found: true,
          procedure: identity(hex(owner.addr), owner.name),
        });
      const layout = await read("iSSj");
      if (!layout.ok) return layout;
      const ranges = segments.safeParse(layout.value.parsed);
      if (!ranges.success) return malformed("iSSj");
      const mapped = ranges.data.some(
        ({ vaddr, vsize }) =>
          BigInt(query) >= BigInt(vaddr) &&
          BigInt(query) < BigInt(vaddr) + BigInt(vsize),
      );
      return answer({
        query_address: query,
        found: false,
        procedure: null,
        reason: mapped ? "not_in_procedure" : "outside_segments",
      });
    }
    const list = await read("aflj");
    if (!list.ok) return list;
    const parsed = functions.safeParse(list.value.parsed);
    if (!parsed.success) return malformed("aflj");
    const rows = parsed.data.map((item) => ({
      address: hex(item.addr),
      value: item.name,
    }));
    const limits = [
      "Static radare2 analysis can miss functions and indirect references.",
    ];
    if (operation === "list_procedures") return answer(rows, limits);
    if (operation === "search_procedures") {
      const matches = await this.#matches(operation, rows, parameters, signal);
      return matches.ok ? answer(matches.value, limits) : matches;
    }
    const selector =
      operation === "xrefs" || operation === "address_name"
        ? parameters.address
        : parameters.procedure;
    const numeric = canonicalAddress(selector);
    const matches = rows.filter((row) =>
      numeric ? row.address === numeric : row.value === selector,
    );
    const selected = matches.length === 1 ? matches[0] : undefined;
    const at = operation === "xrefs" && numeric ? numeric : selected?.address;
    if (!at)
      return err(
        new AnalysisInputError(operation, {
          conformsToInputContract: true,
          userMessage: "The selector did not identify one radare2 function.",
          remediationAction:
            "Use an exact hexadecimal entry from list_procedures.",
        }),
      );
    const fn = parsed.data.find((entry) => hex(entry.addr) === at);
    const procedure = identity(at, fn?.name ?? at);
    const readReferences = async (
      direction: "incoming" | "outgoing" | "xrefs",
    ): Promise<Result<string[], AnalysisError>> => {
      const command = direction === "outgoing" ? "axffj" : "axtj";
      const output = await read(command + " @ " + at);
      if (!output.ok) return output;
      if (direction === "outgoing") {
        const refs = outgoing.safeParse(output.value.parsed);
        if (!refs.success) return malformed(command);
        return ok([
          ...new Set(
            refs.data
              .filter((ref) => ref.type === "CALL")
              .map((ref) => hex(ref.ref)),
          ),
        ]);
      }
      const refs = incoming.safeParse(output.value.parsed);
      if (!refs.success) return malformed(command);
      const values =
        direction === "xrefs"
          ? refs.data.map((ref) => hex(ref.from))
          : refs.data.flatMap((ref) =>
              ref.type === "CALL" && ref.fcn_addr !== undefined
                ? [hex(ref.fcn_addr)]
                : [],
            );
      return ok([...new Set(values)]);
    };
    switch (operation) {
      case "address_name":
        return answer(procedure.name, limits);
      case "procedure_address":
        return answer(at, limits);
      case "procedure_info":
        if (fn?.size === undefined || fn.nbbs === undefined)
          return malformed("aflj");
        return answer(
          {
            name: fn.name,
            entrypoint: at,
            basicblock_count: fn.nbbs,
            length: fn.size,
            signature: fn.signature ?? null,
            locals: [],
            classification: null,
            body: unknownBody,
          },
          [...limits, "Local variables are not evaluated."],
        );
      case "procedure_assembly":
      case "procedure_pseudo_code": {
        const pseudo = operation === "procedure_pseudo_code";
        const command = (pseudo ? "pdc" : "pdf") + " @ " + at;
        const output = await read(command);
        if (!output.ok) return output;
        if (!output.value.output.trim()) return malformed(command);
        return answer(
          output.value.output,
          pseudo ? [...limits, "pdc produces inferred pseudocode."] : limits,
        );
      }
      case "procedure_callers":
      case "procedure_callees":
      case "xrefs": {
        const refs = await readReferences(
          operation === "xrefs"
            ? "xrefs"
            : operation === "procedure_callers"
              ? "incoming"
              : "outgoing",
        );
        return refs.ok ? answer(refs.value, limits) : refs;
      }
      case "read_function_instructions":
      case "analyze_function": {
        const raw = await read("pdfj @ " + at);
        if (!raw.ok) return raw;
        const decoded = instructionList.safeParse(raw.value.parsed);
        if (!decoded.success || hex(decoded.data.addr) !== at)
          return malformed("pdfj");
        const instructions = decoded.data.ops.map(
          (op) => hex(op.addr) + " " + op.opcode,
        );
        if (operation === "read_function_instructions")
          return answer(
            { procedure, instructions, limitations: limits },
            limits,
          );
        const pseudo = await read("pdc @ " + at);
        if (!pseudo.ok) return pseudo;
        const callers = await readReferences("incoming");
        if (!callers.ok) return callers;
        const callees = await readReferences("outgoing");
        if (!callees.ok) return callees;
        const names = new Map(rows.map((row) => [row.address, row.value]));
        const identify = (value: string) =>
          identity(value, names.get(value) ?? value);
        const dossier = parseFunctionDossier({
          procedure: {
            ...procedure,
            signature: fn?.signature ?? null,
            locals: [],
          },
          assembly: instructions,
          pseudocode: pseudo.value.output,
          callers: callers.value.map(identify),
          callees: callees.value.map(identify),
          comments: [],
          incoming_references: [],
          outgoing_references: [],
          referenced_strings: [],
          referenced_names: [],
          basic_blocks: [],
          native_api: null,
          native_value_flow: null,
          facet_availability: {
            pseudocode: pseudo.value.output.trim()
              ? { available: true }
              : unavailable,
            assembly: { available: true },
            callers: { available: true },
            callees: { available: true },
            comments: unavailable,
            references: unavailable,
            strings_names: unavailable,
            cfg: unavailable,
          },
          limitations: [
            ...limits,
            "pdc produces inferred pseudocode. Local variables are not evaluated.",
          ],
        });
        return dossier.ok
          ? answer(dossier.value, dossier.value.limitations)
          : dossier;
      }
      default:
        return err(
          new AnalysisCapabilityUnavailableError(
            RADARE2_PROVIDER_IDENTITY.id,
            operation,
            "Unsupported native query.",
          ),
        );
    }
  }

  async #matches(
    operation: string,
    rows: Row[],
    parameters: ParametersMap,
    signal?: AbortSignal,
  ): Promise<Result<Row[], AnalysisError>> {
    const query = analysisSearchQuerySchema.safeParse(parameters);
    if (!query.success) return err(new AnalysisInputError(operation));
    if (query.data.mode === "literal") {
      const matches = analysisSearchPredicate(query.data);
      return ok(rows.filter((row) => matches(row.value)));
    }
    const indices = await matchRegexValues({
      operation,
      pattern: query.data.pattern,
      caseSensitive: query.data.case_sensitive,
      values: rows.map((row) => row.value),
      signal,
      deadline: this.search.regexMatchingDeadline,
      heapRequest: this.search.regexWorkerHeapRequest,
    });
    return indices.ok
      ? ok(indices.value.map((index) => rows[index]!))
      : indices;
  }
}
