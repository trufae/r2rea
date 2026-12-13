import {
  procedureIdentity as identity,
  readRadare2References,
  referenceLimits,
} from "./Radare2References.js";
import { inspectRadare2Instruction } from "./Radare2Instruction.js";
import {
  readRadare2Mapping,
  resolveRadare2FileOffset,
  inspectRadare2Image,
} from "./Radare2FileMapping.js";
import type { AnalysisError } from "../domain/analysisErrorBase.js";
import type {
  Radare2SessionManager,
  Radare2CommandResult,
} from "./Radare2SessionManager.js";
import { parseFunctionDossier } from "../domain/native/functionDossier.js";
import { z } from "zod";
import {
  AnalysisCapabilityUnavailableError,
  AnalysisInputError,
  AnalysisProtocolError,
} from "../domain/analysisErrorCore.js";
import type { AnalysisProfileCommitment } from "../domain/analysisProfile.js";
import {
  analysisSearchPredicate,
  analysisSearchQuerySchema,
} from "../domain/analysisSearch.js";
import type { Evidence } from "../domain/evidence.js";
import type { JsonValue } from "../domain/jsonValue.js";
import { err, ok, type Result } from "../domain/result.js";
import {
  createAnalysisExecution,
  type AnalysisExecution,
  type AnalysisOperation,
} from "../ports/AnalysisProvider.js";
import { matchRegexValues } from "../process/RegexMatcher.js";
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
  .array(
    z.object({
      name: z.string(),
      vaddr: address,
      vsize: address,
      perm: z.string().regex(/^[\-srwx]+$/u),
    }),
  )
  .nonempty();
const symbols = z.array(z.object({ name: z.string(), vaddr: address }));
const instructionList = z.object({
  addr: address,
  ops: z
    .array(z.object({ addr: address, opcode: z.string().min(1) }))
    .nonempty(),
});
const unavailable = {
  available: false,
  reason: "This radare2 query does not report this facet.",
} as const;

const strings = z.array(z.object({ vaddr: address, string: z.string() }));
const hex = (n: number) => "0x" + n.toString(16);
const canonicalAddress = (value: unknown) =>
  typeof value === "string" && /^0x[0-9a-f]{1,16}$/iu.test(value)
    ? "0x" + BigInt(value).toString(16)
    : undefined;
type Row = { address: string; value: string };
type Observation = Result<AnalysisExecution, AnalysisError>;
type ParametersMap = Readonly<Record<string, JsonValue>>;

const limits = [
  "Static radare2 analysis can miss functions and indirect references.",
];
type Selection = {
  at: string;
  fn: z.infer<typeof functions>[number] | undefined;
  names: ReadonlyMap<string, string>;
};

/** A single native observation owns its command list and source Evidence. */
export class Radare2NativeQuery {
  readonly sources: Evidence[] = [];
  constructor(
    private readonly operation: AnalysisOperation,
    private readonly parameters: ParametersMap,
    private readonly context: {
      readonly search: Radare2SearchSettings;
      readonly signal: AbortSignal | undefined;
      readonly profile: AnalysisProfileCommitment;
      readonly execute: (
        command: string,
      ) => ReturnType<Radare2SessionManager["execute"]>;
    },
  ) {}

  async read(
    command: string,
  ): Promise<Result<Radare2CommandResult, AnalysisError>> {
    const reply = await this.context.execute(command);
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
    this.sources.push(evidence);
    return ok(result);
  }
  answer(value: unknown, limitations: string[] = []): Observation {
    const profile = this.context.profile;
    return ok(
      createAnalysisExecution(value, profile.provider, {
        analysisProfile: profile,
        sourceEvidence: this.sources,
        cachePolicy: "live",
        limitations,
      }),
    );
  }
  malformed(command: string): Result<never, AnalysisError> {
    return err(
      new AnalysisProtocolError(
        "Unexpected or unsafe radare2 output for " + command + ".",
        {
          partialObservation: this.sources[this.sources.length - 1]!,
        },
      ),
    );
  }
  inventory(): Promise<Observation> | undefined {
    switch (this.operation) {
      case "list_strings":
      case "search_strings":
        return this.strings();
      case "list_segments":
        return this.segments();
      case "list_names":
        return this.names();
      case "inspect_native_load_image":
        return inspectRadare2Image(this);
      case "inspect_native_instruction":
      case "resolve_native_call_targets": {
        const at = canonicalAddress(this.parameters.address);
        if (!at)
          return Promise.resolve(err(new AnalysisInputError(this.operation)));
        return inspectRadare2Instruction(this, at, this.operation);
      }
      case "read_bytes":
      case "address_to_file_offset": {
        const at = canonicalAddress(this.parameters.address);
        if (!at)
          return Promise.resolve(err(new AnalysisInputError(this.operation)));
        return readRadare2Mapping(
          this,
          this.operation,
          at,
          this.parameters.length,
        );
      }
      default:
        return undefined;
    }
  }

  private async segments(): Promise<Observation> {
    const raw = await this.read("iSSj");
    if (!raw.ok) return raw;
    const parsed = segments.safeParse(raw.value.parsed);
    if (!parsed.success) return this.malformed("iSSj");
    return this.answer(
      parsed.data.map(({ name, vaddr, vsize, perm }) => ({
        name,
        start: hex(vaddr),
        end: "0x" + (BigInt(vaddr) + BigInt(vsize)).toString(16),
        readable: perm.includes("r"),
        writable: perm.includes("w"),
        executable: perm.includes("x"),
        permissions: { available: true, source: "radare2-segment" },
        provenance: "radare2-segment",
        sections: [],
      })),
      [
        "Segment boundaries and permissions come from iSSj. Nested sections were not examined.",
      ],
    );
  }

  private async names(): Promise<Observation> {
    const filter = canonicalAddress(this.parameters.address);
    if (this.parameters.address !== undefined && !filter)
      return err(new AnalysisInputError(this.operation));
    const raw = await this.read("isj");
    if (!raw.ok) return raw;
    const parsed = symbols.safeParse(raw.value.parsed);
    if (!parsed.success) return this.malformed("isj");
    return this.answer(
      parsed.data.flatMap(({ name, vaddr }) => {
        const at = hex(vaddr);
        return filter && filter !== at ? [] : [{ address: at, value: name }];
      }),
      [
        "Includes symbols from the binary loader. Analysis-generated flags are not included.",
      ],
    );
  }

  private async strings(): Promise<Observation> {
    const { operation, parameters } = this;
    const { signal } = this.context;
    const output = await this.read("izj");
    if (!output.ok) return output;
    const parsed = strings.safeParse(output.value.parsed);
    if (!parsed.success) return this.malformed("izj");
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
        : ok(selected ? rows.filter((row) => row.address === selected) : rows);
    return matches.ok
      ? this.answer(matches.value, [
          "Covers the radare2 string inventory in recognized sections.",
        ])
      : matches;
  }

  async containingProcedure(): Promise<Observation> {
    const { operation, parameters } = this;
    const query = canonicalAddress(parameters.address);
    if (!query) return err(new AnalysisInputError(operation));
    const info = await this.read("afij @ " + query);
    if (!info.ok) return info;
    const owners = functions.safeParse(info.value.parsed);
    if (!owners.success || owners.data.length > 1)
      return this.malformed("afij");
    const owner = owners.data[0];
    if (owner)
      return this.answer({
        query_address: query,
        found: true,
        procedure: identity(hex(owner.addr), owner.name),
      });
    const layout = await this.read("iSSj");
    if (!layout.ok) return layout;
    const ranges = segments.safeParse(layout.value.parsed);
    if (!ranges.success) return this.malformed("iSSj");
    const mapped = ranges.data.some(
      ({ vaddr, vsize }) =>
        BigInt(query) >= BigInt(vaddr) &&
        BigInt(query) < BigInt(vaddr) + BigInt(vsize),
    );
    return this.answer({
      query_address: query,
      found: false,
      procedure: null,
      reason: mapped ? "not_in_procedure" : "outside_segments",
    });
  }

  async functions(): Promise<Observation> {
    const { operation, parameters } = this;
    const { signal } = this.context;
    const list = await this.read("aflj");
    if (!list.ok) return list;
    const parsed = functions.safeParse(list.value.parsed);
    if (!parsed.success) return this.malformed("aflj");
    const rows = parsed.data.map((item) => ({
      address: hex(item.addr),
      value: item.name,
    }));
    if (operation === "list_procedures") return this.answer(rows, limits);
    if (operation === "search_procedures") {
      const matches = await this.#matches(operation, rows, parameters, signal);
      return matches.ok ? this.answer(matches.value, limits) : matches;
    }
    const selector =
      operation === "xrefs" || operation === "address_name"
        ? parameters.address
        : parameters.procedure;
    let numeric = canonicalAddress(selector);
    if (
      operation === "procedure_pseudo_code" &&
      typeof selector === "string" &&
      selector.startsWith("file-offset:")
    ) {
      const offset = canonicalAddress(selector.slice("file-offset:".length));
      if (!offset)
        return err(
          new AnalysisInputError(operation, {
            userMessage:
              "Use a hexadecimal file offset such as file-offset:0x78.",
          }),
        );
      const entry = await resolveRadare2FileOffset(this, BigInt(offset));
      if (!entry.ok) return entry;
      numeric = entry.value;
    }
    const matches = rows.filter((row) =>
      numeric ? row.address === numeric : row.value === selector,
    );
    const selected = matches.length === 1 ? matches[0] : undefined;
    const acceptAddress =
      operation === "xrefs" ||
      (operation === "procedure_references" &&
        parameters.direction === "incoming");
    const at = acceptAddress && numeric ? numeric : selected?.address;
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

    return this.#function({
      at,
      fn,
      names: new Map(rows.map((row) => [row.address, row.value])),
    });
  }
  async #render(at: string, pseudo: boolean): Promise<Observation> {
    const command = (pseudo ? "pdc" : "pdf") + " @ " + at;
    const output = await this.read(command);
    if (!output.ok) return output;
    if (!output.value.output.trim()) return this.malformed(command);
    return this.answer(
      output.value.output,
      pseudo ? [...limits, "pdc produces inferred pseudocode."] : limits,
    );
  }
  async #function(selection: Selection): Promise<Observation> {
    const { at, fn } = selection;
    const operation = this.operation;
    const procedure = identity(at, fn?.name ?? at);
    switch (operation) {
      case "address_name":
        return this.answer(procedure.name, limits);
      case "procedure_address":
        return this.answer(at, limits);
      case "procedure_info":
        if (fn?.size === undefined || fn.nbbs === undefined)
          return this.malformed("aflj");
        return this.answer(
          {
            name: fn.name,
            entrypoint: at,
            basicblock_count: fn.nbbs,
            length: fn.size,
            signature: fn.signature ?? null,
            locals: [],
            classification: null,
            body: procedure.body,
          },
          [...limits, "Local variables are not evaluated."],
        );
      case "procedure_assembly":
      case "procedure_pseudo_code":
        return this.#render(at, operation === "procedure_pseudo_code");
      case "procedure_references":
      case "procedure_callers":
      case "procedure_callees":
      case "xrefs": {
        const direction =
          operation === "procedure_references"
            ? (this.parameters.direction ?? "outgoing")
            : operation === "procedure_callees"
              ? "outgoing"
              : "incoming";
        if (direction !== "incoming" && direction !== "outgoing")
          return err(new AnalysisInputError(operation));
        const refs = await readRadare2References(
          this,
          at,
          direction,
          selection.names,
        );
        if (!refs.ok) return refs;
        if (operation === "procedure_references")
          return this.answer(
            {
              procedure,
              direction,
              reference_kinds_available: false,
              unresolved_calls: [],
              references: refs.value.edges,
            },
            referenceLimits,
          );
        if (operation === "xrefs")
          return this.answer(
            [...new Set(refs.value.edges.map((edge) => edge.source_address))],
            limits,
          );
        return this.answer(refs.value.calls, limits);
      }
      case "read_function_instructions":
      case "analyze_function":
        return this.#instructions(selection);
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

  async #instructions({ at, fn, names }: Selection): Promise<Observation> {
    const operation = this.operation;
    const procedure = identity(at, fn?.name ?? at);
    const raw = await this.read("pdfj @ " + at);
    if (!raw.ok) return raw;
    const decoded = instructionList.safeParse(raw.value.parsed);
    if (!decoded.success || hex(decoded.data.addr) !== at)
      return this.malformed("pdfj");
    const instructions = decoded.data.ops.map(
      (op) => hex(op.addr) + " " + op.opcode,
    );
    if (operation === "read_function_instructions")
      return this.answer(
        { procedure, instructions, limitations: limits },
        limits,
      );
    const pseudo = await this.read("pdc @ " + at);
    if (!pseudo.ok) return pseudo;
    const callers = await readRadare2References(this, at, "incoming", names);
    if (!callers.ok) return callers;
    const callees = await readRadare2References(this, at, "outgoing", names);
    if (!callees.ok) return callees;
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
      callers: callers.value.calls.map(identify),
      callees: callees.value.calls.map(identify),
      comments: [],
      incoming_references: callers.value.edges.filter(
        (edge) => edge.source_procedure?.address !== at,
      ),
      outgoing_references: callees.value.edges,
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
        references: { available: true },
        strings_names: unavailable,
        cfg: unavailable,
      },
      limitations: [
        ...limits,
        ...referenceLimits,
        "pdc produces inferred pseudocode. Local variables are not evaluated.",
      ],
    });
    return dossier.ok
      ? this.answer(dossier.value, dossier.value.limitations)
      : dossier;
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
      deadline: this.context.search.regexMatchingDeadline,
      heapRequest: this.context.search.regexWorkerHeapRequest,
    });
    return indices.ok
      ? ok(indices.value.map((index) => rows[index]!))
      : indices;
  }
}
