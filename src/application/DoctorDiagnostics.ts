import {
  reportedRuntimeVersion,
  SUPPORTED_NODE_VERSION_PROSE,
  supportsJavaScriptRuntime,
} from "../domain/runtimeVersion.js";
import { macosMajorVersion } from "../domain/macosVersion.js";
import type { DoctorHost } from "./Doctor.js";
import {
  type DoctorCheck,
  type DoctorProviderInspection,
} from "../ports/DoctorProviderInspection.js";
import { settleConcurrent } from "./settleConcurrent.js";

/** Ordered environment diagnostics consumed by the Doctor report assembler. */
export interface DoctorDiagnostics {
  readonly checks: readonly DoctorCheck[];
  readonly providerInspections?: readonly DoctorProviderInspection[];
}

/** Collect host, provider, and optional-target diagnostics without mutation. */
export const collectDoctorDiagnostics = async (
  target: string | undefined,
  host: DoctorHost,
  clients: readonly string[] = [],
): Promise<DoctorDiagnostics> => {
  const checks: DoctorCheck[] = [nodeCheck(host)];
  const [resolvedHostCheck, providers, targetCheck] = await settleConcurrent([
    hostCheck(host),
    collectProviderDiagnostics(host, clients),
    optionalTargetCheck(target, host),
  ]);
  checks.push(resolvedHostCheck, ...providers.checks);
  if (targetCheck !== undefined) checks.push(targetCheck);
  return { ...providers, checks };
};

const collectProviderDiagnostics = async (
  host: DoctorHost,
  clients: readonly string[],
): Promise<DoctorDiagnostics> => {
  const providerInspections = (await host.providerInspections?.(clients)) ?? [];
  return {
    providerInspections,
    checks: [
      ...runtimeConfigurationChecks(host),
      ...providerInspections.flatMap(providerDoctorChecks),
    ],
  };
};
/** Runtime support follows the shared rule, which judges Bun by its Node.js compatibility. */
export const nodeCheck = ({
  runtime,
}: Pick<DoctorHost, "runtime">): DoctorCheck => {
  const failure = {
    remediation: `Install ${SUPPORTED_NODE_VERSION_PROSE}.`,
    classification: "missing_dependency",
  } as const;
  const result = check(
    "node",
    supportsJavaScriptRuntime(runtime),
    runtime.id === "node"
      ? runtime.version
      : `Bun ${runtime.version} (Node.js ${runtime.nodeCompatibilityVersion} compatibility)`,
    failure,
  );
  const { id, ...details } = reportedRuntimeVersion(runtime);
  return { ...result, details: { runtime: id, ...details } };
};

const hostCheck = async (host: DoctorHost): Promise<DoctorCheck> => {
  const macosVersion =
    host.platform === "darwin" ? await host.macosVersion() : undefined;
  const macosMajor = macosMajorVersion(macosVersion);
  if (host.platform === "darwin" && macosMajor === undefined)
    return {
      name: "host",
      ok: false,
      classification: "unknown",
      detail:
        macosVersion === undefined
          ? "The macOS version could not be determined."
          : `The macOS version probe returned an unrecognized value: ${JSON.stringify(macosVersion)}.`,
      remediation: "Check /usr/bin/sw_vers -productVersion and rerun doctor.",
    };
  const supported =
    (host.platform === "darwin" &&
      macosMajor !== undefined &&
      macosMajor >= 12) ||
    host.platform === "linux" ||
    (host.platform === "win32" && host.architecture === "x64");
  const detail = macosVersion ?? host.platform + " " + host.architecture;
  return check("host", supported, detail, {
    remediation:
      "Check your radare2 installation with r2rea doctor --provider radare2 on macOS 12+, Linux or Windows x64.",
    classification: "unsupported_host",
  });
};

const runtimeConfigurationChecks = (
  host: DoctorHost,
): readonly DoctorCheck[] => {
  const issues = host.nativeConfiguration?.issues;
  if (issues === undefined || issues.length === 0) return [];
  const grouped: { setting: string; constraints: string[] }[] = [];
  for (const issue of issues) {
    const existing = grouped.find((item) => item.setting === issue.setting);
    if (existing === undefined)
      grouped.push({ setting: issue.setting, constraints: [issue.constraint] });
    else existing.constraints.push(issue.constraint);
  }
  return grouped.map(({ setting, constraints }) => ({
    ...check(
      `runtime-configuration:${setting}`,
      false,
      constraints
        .map((constraint) =>
          constraint.includes(setting)
            ? constraint.replace(/\.$/u, "")
            : `${setting}: ${constraint}`,
        )
        .join("; "),
      {
        classification: "config_drift",
        remediation: `Correct ${setting} in the environment that starts REA (your shell or the MCP client's registration), then rerun.`,
      },
    ),
    details: { setting },
  }));
};

const optionalTargetCheck = async (
  target: string | undefined,
  host: DoctorHost,
): Promise<DoctorCheck | undefined> =>
  target === undefined ? undefined : host.inspectTarget(target);

const check = (
  name: string,
  ok: boolean,
  detail: string | undefined,
  failure: {
    readonly remediation: string;
    readonly classification: Exclude<DoctorCheck["classification"], "healthy">;
  },
): DoctorCheck => ({
  name,
  ok,
  classification: ok ? "healthy" : failure.classification,
  ...(detail === undefined ? {} : { detail }),
  ...(ok ? {} : { remediation: failure.remediation }),
});

const providerDoctorChecks = (
  inspection: DoctorProviderInspection,
): readonly DoctorCheck[] =>
  inspection.checks.map((candidate) => ({
    name:
      candidate.name === "configuration"
        ? inspection.id
        : `${inspection.id}-${candidate.name}`,
    ok: candidate.ok,
    classification: candidate.classification,
    detail: candidate.detail,
    ...(candidate.remediation === null
      ? {}
      : { remediation: candidate.remediation }),
    ...(candidate.details === undefined ? {} : { details: candidate.details }),
  }));
