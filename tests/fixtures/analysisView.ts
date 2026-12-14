import type { AnalysisViewParent } from "../../src/domain/analysisView/analysisViewParent.js";
import { unknownTarget } from "../../src/domain/targetIdentity.js";
import type { JsonValue } from "../../src/domain/jsonValue.js";
import {
  apiSurfaceHar,
  environmentManifestHar,
  environmentStateHar,
} from "./historicalHar.js";
import { webNetworkCaptureSchema } from "../../src/domain/webNetworkCapture.js";
import { JAVASCRIPT_APPLICATION_EVIDENCE_EXAMPLE } from "../../src/contracts/javascript/javascriptRuntimeReconciliationExample.js";
import { createEvidence, type Evidence } from "../../src/domain/evidence.js";
import { JAVASCRIPT_APPLICATION_PROVIDER } from "../../src/domain/investigationProviders.js";
import type { JavaScriptApplicationAnalysisResult } from "../../src/domain/javascript/javascriptApplicationAnalysis.js";
import { javascriptApplicationAnalysisResultSchema } from "../../src/domain/javascript/javascriptApplicationAnalysis.js";
import {
  createJavaScriptApplicationGraph,
  createJavaScriptApplicationNode,
} from "../../src/domain/javascript/javascriptApplicationGraph.js";
import { createJavaScriptSemanticGraph } from "../../src/domain/javascript/javascriptSemanticGraph.js";
import { fixtureFunctionDossier } from "../../src/domain/nativeValues.fixture.js";
import { functionDossierSchema } from "../../src/domain/native/functionDossier.js";
import type { RelationshipCoverage } from "../../src/domain/relationshipCoverage.js";

/** Canonical portable Evidence; no native provider is started by this fixture. */
export const analysisViewNativeEvidence = (
  relationshipCoverage?: RelationshipCoverage,
): Evidence =>
  createEvidence(
    { path: "/fixtures/native.exe", format: "pe", sha256: "a".repeat(64) },
    { id: "fixture", name: "Fixture", version: "1" },
    {
      operation: "analyze_function",
      parameters: { address: "0x401000" },
      result: {
        ...functionDossierSchema.parse(fixtureFunctionDossier()),
        limitations: ["Fixture dossier caveat"],
      },
      ...(relationshipCoverage === undefined ? {} : { relationshipCoverage }),
    },
  );

/** Minimal authenticated JavaScript application analysis used by view tests. */
export const analysisViewJavaScriptAnalysis =
  (): JavaScriptApplicationAnalysisResult =>
    javascriptApplicationAnalysisResultSchema.parse(
      JAVASCRIPT_APPLICATION_EVIDENCE_EXAMPLE.normalized_result,
    );

/** Application analysis whose module observations include source text. */
export const analysisViewJavaScriptAnalysisWithSource =
  (): JavaScriptApplicationAnalysisResult => {
    const analysis = analysisViewJavaScriptAnalysis();
    const original = analysis.graph.nodes[0];
    if (original === undefined)
      throw new Error("JavaScript application example is missing its module");
    const withSource = createJavaScriptApplicationNode({
      kind: original.kind,
      identity: original.identity,
      observations: original.observations.map((observation) => ({
        label: observation.label,
        properties: {
          ...observation.properties,
          source: "export const secret = 1;\n",
          text: "should not leak",
        },
        evidence: observation.evidence,
      })),
    });
    const graph = createJavaScriptApplicationGraph({
      schema: "JavaScriptApplicationGraph",
      root_node_ids: [withSource.node_id],
      nodes: [withSource],
      edges: [],
      coverage: analysis.graph.coverage,
      limitations: analysis.graph.limitations,
    });
    return analysisViewBindJavaScriptGraphs(analysis, graph);
  };

/** Rebind a companion semantic graph after replacing the application graph. */
export const analysisViewBindJavaScriptGraphs = (
  analysis: JavaScriptApplicationAnalysisResult,
  graph: ReturnType<typeof createJavaScriptApplicationGraph>,
): JavaScriptApplicationAnalysisResult => {
  const { graph_id: _graphId, ...semantic } = analysis.semantic_graph;
  return javascriptApplicationAnalysisResultSchema.parse({
    ...analysis,
    graph,
    semantic_graph: createJavaScriptSemanticGraph({
      ...semantic,
      application_graph_id: graph.graph_id,
    }),
  });
};

/** Wrap JavaScript application analysis as producer Evidence. */
export const analysisViewJavaScriptEvidence = (
  analysis: JavaScriptApplicationAnalysisResult = analysisViewJavaScriptAnalysis(),
): Evidence =>
  createEvidence(
    {
      path: analysis.input_path,
      format: analysis.format,
      sha256: analysis.root_artifact_sha256,
    },
    { ...JAVASCRIPT_APPLICATION_PROVIDER },
    {
      predicateType: "rea.javascript-application-analysis",
      operation: "analyze_javascript_application",
      parameters: { input_path: analysis.input_path, format: analysis.format },
      result: analysis,
      confidence: "derived",
      authority: "shipped-artifact",
      limitations: analysis.limitations,
    },
  );

/** Capture parent with explicit producer ordinals, including excluded URL values. */
export const analysisViewCaptureFixture = () =>
  webNetworkCaptureSchema.parse({
    artifact: {
      path: "/fixtures/surface.har",
      sha256: "c".repeat(64),
      bytes: 1024,
    },
    format: "har",
    decoder: { id: "fixture", name: "fixture", version: "1" },
    container: {
      reported: {},
      numeric_literals: [],
      redactions: [],
      records_pointer: "/log/entries",
    },
    total_records: 15,
    records: [
      ...apiSurfaceHar().log.entries,
      { request: { method: "GET", url: null } },
      { request: { method: "GET", url: "invalid URL" } },
    ].map((reported, ordinal) => ({
      ordinal,
      location: { kind: "json-pointer", pointer: `/log/entries/${ordinal}` },
      reported,
      binary_fields: [],
      numeric_literals: [],
      redactions: [],
      limitations: [],
    })),
    runtime_attribution: "unknown",
    limitations: [],
  });

export const analysisViewCaptureEvidence = (
  capture = analysisViewCaptureFixture(),
  sensitiveValueCount = 0,
): Evidence =>
  createEvidence(
    capture.artifact.sha256 === null
      ? unknownTarget("not-observed")
      : {
          path: capture.artifact.path,
          sha256: capture.artifact.sha256,
          format: "file",
        },
    { id: "fixture", name: "fixture", version: "1" },
    {
      operation: "inspect_web_network_capture",
      parameters: { sensitive_value_count: sensitiveValueCount },
      result: capture,
      confidence: "observed",
    },
  );

/** A small encoded capture whose many short objects expand during validation. */
export const analysisViewObjectDenseCapture = (headerCount = 100_000) => {
  const capture = analysisViewCaptureFixture();
  capture.records = capture.records.slice(0, 1);
  capture.total_records = 1;
  capture.records[0]!.reported = {
    request: {
      method: "GET",
      url: "https://api.test/items/1",
      headers: Array.from({ length: headerCount }, () => ({
        name: "x",
        value: "y",
      })),
    },
  };
  return capture;
};

/** Capture parent decoded from the Grafana-shaped HAR with producer ordinals intact. */
export const environmentManifestCaptureFixture = (
  entries: readonly JsonValue[] = environmentManifestHar().log.entries,
) => {
  const capture = analysisViewCaptureFixture();
  capture.artifact.path = "/fixtures/environment-manifest.har";
  capture.total_records = entries.length;
  capture.records = entries.map((reported, ordinal) => ({
    ...capture.records[0]!,
    ordinal,
    location: { kind: "json-pointer", pointer: `/log/entries/${ordinal}` },
    reported,
  }));
  return capture;
};

export const environmentStateStartOrderCases = [
  {
    spelling: "minute-only offset timestamps",
    starts: ["2026-10-20T09:00Z", "2026-10-20T09:02Z", "2026-10-20T09:01Z"],
  },
  {
    spelling: "ten-digit fractional timestamps",
    starts: [
      "2026-10-20T09:00:00.0000000001Z",
      "2026-10-20T09:00:00.0000000003Z",
      "2026-10-20T09:00:00.0000000002Z",
    ],
  },
] as const;

/** Three exchanges whose recorded start order differs from their file order. */
export const environmentStatePreWriteEntries = (starts: readonly string[]) =>
  starts.map((startedDateTime, ordinal) => ({
    startedDateTime,
    // Zero-duration requests isolate start ordering from interval precision.
    time: 0,
    request: {
      method: ordinal === 2 ? "PATCH" : "GET",
      url: "http://app.example/api/settings",
      ...(ordinal === 2
        ? {
            postData: {
              mimeType: "application/json",
              text: '{"theme":"dark"}',
            },
          }
        : {}),
    },
    response: {
      status: 200,
      content: {
        mimeType: "application/json",
        text: ordinal === 0 ? '{"theme":"light"}' : '{"theme":"dark"}',
      },
    },
  }));

/** The Grafana-shaped capture with every recorded URL moved to a loopback origin. */
export const loopbackCapture = (): Evidence =>
  analysisViewCaptureEvidence(
    JSON.parse(
      JSON.stringify(environmentManifestCaptureFixture()).replaceAll(
        /https?:\/\/grafana\.example/gu,
        "http://127.0.0.1:3000",
      ),
    ) as ReturnType<typeof environmentManifestCaptureFixture>,
  );

/** The same capture with distinct start times, as the environment-state view orders it. */
export const environmentStateCaptureFixture = () =>
  environmentManifestCaptureFixture(environmentStateHar().log.entries);

/** Parent facts passed to a view of captured traffic. */
export const captureParent = (
  evidence: Evidence = analysisViewCaptureEvidence(
    environmentStateCaptureFixture(),
  ),
): AnalysisViewParent => ({
  predicateType: evidence.predicate_type,
  evidenceId: evidence.evidence_id,
  operation: evidence.operation,
  normalizedResult: evidence.normalized_result,
  subject: evidence.subject,
  limitations: [],
  parameters: evidence.parameters,
});

/** One synthetic exchange. A string response body is recorded as written. */
export type TimedCaptureRow = readonly [
  method: string,
  path: string,
  body?: JsonValue,
  status?: number,
  request?: JsonValue | undefined,
  durationMs?: number,
  startOffsetSeconds?: number | undefined,
];

/** Capture Evidence of HAR entries on one origin, one second apart by default. */
export const timedCaptureEvidence = (
  rows: readonly TimedCaptureRow[],
): Evidence =>
  analysisViewCaptureEvidence(
    environmentManifestCaptureFixture(
      rows.map(
        (
          [
            method,
            path,
            body = null,
            status = 200,
            sent,
            durationMs = 5,
            startOffsetSeconds,
          ],
          index,
        ) => {
          const startedDateTime = new Date(
            Date.parse("2026-10-17T18:00:00.000Z") +
              (startOffsetSeconds ?? index) * 1000,
          ).toISOString();
          const text = sent === undefined ? undefined : JSON.stringify(sent);
          return {
            startedDateTime,
            time: durationMs,
            request: {
              method,
              url: `http://app.example${path}`,
              bodySize: text === undefined ? 0 : Buffer.byteLength(text),
              ...(text === undefined
                ? {}
                : { postData: { mimeType: "application/json", text } }),
            },
            response: {
              status,
              content: {
                mimeType: "application/json",
                text: typeof body === "string" ? body : JSON.stringify(body),
              },
            },
          };
        },
      ),
    ),
  );
