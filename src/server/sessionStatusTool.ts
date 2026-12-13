import type { ServerContext } from "@modelcontextprotocol/server";
import type { z } from "zod";

import type { CapabilityAvailabilityProbes } from "../application/CapabilityAvailability.js";
import {
  BINARY_SESSION_SUMMARY_OMITTED_FIELDS,
  type BinarySessionDetail,
} from "../contracts/sessionStatusContract.js";
import type { EvidenceMcpServer } from "./EvidenceMcpServer.js";

import type { BinarySessionPort } from "../application/binary/BinarySessionPort.js";
import { AnalysisError } from "../domain/analysisErrorBase.js";
import {
  buildCapabilityInventory,
  compactToolAvailability,
} from "../application/CapabilityInventory.js";
import { restrictAdvertisedCapabilities } from "../application/binary/BinarySessionStatus.js";
import { toolContract } from "../contracts/toolContracts.js";
import type {
  ClientFeatureAvailability,
  ToolAvailability,
} from "../contracts/toolOutputSchemaPrimitives.js";
import { ownedJsonObjectSchema, type JsonValue } from "../domain/jsonValue.js";
import { createServerIdentity } from "../process/ServerIdentity.js";
import { mcpClientMetadata } from "./mcpClientMetadata.js";
import type { AvailabilityPolicy } from "../application/CapabilityInventory.js";
import { err, ok, type Result } from "../domain/result.js";
import { CURRENT_ENTRYPOINT_PATH } from "../process/CurrentEntrypointPath.js";

/** The parsed `binary_session` request. */
export type BinarySessionStatusInput = z.output<
  ReturnType<typeof toolContract<"binary_session">>["inputSchema"]
>;

/** Inputs required to report binary session status. */
export interface SessionStatusToolOptions extends CapabilityAvailabilityProbes {
  readonly server: EvidenceMcpServer;
  readonly session: BinarySessionPort;
  readonly startedAt: string;
  readonly availabilityPolicy: () => AvailabilityPolicy;
}

/** Report provider, target and tool availability for one status request. */
export const readSessionStatus = async (
  options: SessionStatusToolOptions,
  input: BinarySessionStatusInput,
  context: ServerContext,
): Promise<Result<JsonValue, AnalysisError>> => {
  const { server, session, startedAt, availabilityPolicy } = options;
  const { client, clientFeatures, protocolVersion } = mcpClientMetadata(
    context,
    server.server,
  );
  let status: JsonValue;
  try {
    status = await session.status({
      signal: context.mcpReq.signal,
      detail: input.detail,
      refreshCandidates: input.refresh_candidates,
    });
  } catch (cause) {
    if (!(cause instanceof AnalysisError)) throw cause;
    return err(cause);
  }
  const statusObject = status as unknown as Readonly<
    Record<string, import("../domain/jsonValue.js").JsonValue>
  >;
  // Availability is derived from the complete provider facts: an
  // advertised composed tool still depends on direct operations the
  // registration hides. Advertisement narrows only the public report.
  const toolAvailability = buildCapabilityInventory(
    status,
    availabilityPolicy(),
    (name) => server.advertisesTool(name),
  );
  const serverIdentity = createServerIdentity({
    startedAt,
    commandPath: CURRENT_ENTRYPOINT_PATH,
    catalog: server.catalogIdentity,
    expected: {
      ...(input.expected_package_version === undefined
        ? {}
        : { package_version: input.expected_package_version }),
      ...(input.expected_catalog_digest === undefined
        ? {}
        : { catalog_digest: input.expected_catalog_digest }),
      ...(input.expected_server_path === undefined
        ? {}
        : { server_path: input.expected_server_path }),
    },
    ...(client === undefined ? {} : { client }),
    ...(protocolVersion === undefined ? {} : { protocolVersion }),
  });
  return ok(
    projectSessionStatus({
      detail: input.detail,
      status: restrictAdvertisedCapabilities(statusObject, (operation) =>
        server.advertisesTool(operation),
      ),
      toolAvailability,
      serverIdentity,
      clientFeatures,
    }),
  );
};

const projectSessionStatus = (options: {
  readonly detail: BinarySessionDetail;
  readonly status: Readonly<
    Record<string, import("../domain/jsonValue.js").JsonValue>
  >;
  readonly toolAvailability: readonly ToolAvailability[];
  readonly serverIdentity: ReturnType<typeof createServerIdentity>;
  readonly clientFeatures: ClientFeatureAvailability;
}) =>
  ownedJsonObjectSchema.parse({
    ...options.status,
    detail: options.detail,
    ...(options.detail === "summary"
      ? { omitted_fields: [...BINARY_SESSION_SUMMARY_OMITTED_FIELDS] }
      : {}),
    tool_availability: compactToolAvailability(
      options.toolAvailability,
      options.detail,
    ),
    client_features: options.clientFeatures,
    server_identity: options.serverIdentity,
  });
