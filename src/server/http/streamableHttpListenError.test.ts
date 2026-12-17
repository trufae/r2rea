import { expect, it } from "vitest";
import {
  StreamableHttpListenError,
  StreamableHttpHostAllowlistError,
} from "./streamableHttpListenError.js";

it("reports a missing host allowlist without port advice", () => {
  const error = new StreamableHttpListenError(
    new StreamableHttpHostAllowlistError("0.0.0.0"),
  );
  expect(error.classification).toEqual({
    ok: true,
    value: { kind: "host_allowlist", reason: "missing" },
  });
  expect(error.remediationAction).toContain("Set MCP_ALLOWED_HOSTS");
  expect(error.remediationAction).not.toContain("Choose another --port");
});

it.each([
  ["ENOTFOUND", "host_lookup", "--host or MCP_HOST"],
  ["EADDRINUSE", "port_in_use", "Choose another --port"],
  ["EACCES", "permission_denied", "permitted to bind"],
  ["EPERM", "permission_denied", "permitted to bind"],
  ["EADDRNOTAVAIL", "host_unavailable", "address assigned to this machine"],
  ["EIO", "unclassified", "Check the selected listener host, port"],
] as const)(
  "projects typed listener failure %s without parsing the error display text",
  (systemCode, kind, remediationText) => {
    const cause = Object.assign(
      new Error(
        systemCode === "EIO"
          ? "display mentions EADDRINUSE, but errno is EIO"
          : "controlled listener failure",
      ),
      { code: systemCode },
    );
    const listenError = new StreamableHttpListenError(cause);
    expect(listenError.cause).toBe(cause);
    expect(listenError.phase).toBe("startup");
    expect(listenError.classification).toEqual(
      kind === "unclassified"
        ? { ok: false, error: { kind, systemCode } }
        : { ok: true, value: { kind, systemCode } },
    );
    expect(listenError.remediationAction).toContain(remediationText);
    expect(
      listenError.remediationAction.includes("stop the process using it"),
    ).toBe(kind === "port_in_use");
  },
);

it("retains an after-bind listener failure as a serving-phase error", () => {
  const cause = Object.assign(new Error("socket failed after bind"), {
    code: "EIO",
  });
  const listenError = new StreamableHttpListenError(cause, "serving");
  expect(listenError.cause).toBe(cause);
  expect(listenError.message).toContain("failed after binding");
  expect(listenError.message).not.toContain("could not bind");
  expect(listenError.phase).toBe("serving");
  expect(listenError.classification).toEqual({
    ok: false,
    error: { kind: "unclassified", systemCode: "EIO" },
  });
});
