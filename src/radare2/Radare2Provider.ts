import { RADARE2_OPERATIONS } from "../domain/radare2Operations.js";
import type { AppConfig } from "../config/types.js";
import type { BinaryTarget } from "../domain/binaryTargetTypes.js";
import {
  AnalysisCapabilityUnavailableError,
  cancelledBy,
} from "../domain/analysisErrorCore.js";
import {
  createAnalysisProfile,
  type AnalysisProfileCommitment,
} from "../domain/analysisProfile.js";
import { err, ok } from "../domain/result.js";
import type {
  AnalysisProfileResolutionOptions,
  AnalysisProviderCandidate,
  CapabilityDescriptor,
  ProviderAvailability,
  ProviderTargetSupport,
} from "../ports/AnalysisProvider.js";
import { HOST_PLATFORM } from "../platform/HostPlatform.js";
import { resolveProviderExecutable } from "../process/resolveWindowsProviderExecutable.js";
import { RADARE2_PROVIDER_IDENTITY } from "./Radare2Command.js";
import { inspectRadare2Provider } from "./Radare2Doctor.js";
import { Radare2AnalysisClient } from "./Radare2AnalysisClient.js";

export type Radare2SearchSettings = Pick<
  AppConfig,
  "regexMatchingDeadline" | "regexWorkerHeapRequest"
>;

export class Radare2Provider implements AnalysisProviderCandidate {
  constructor(
    private readonly environment: Readonly<NodeJS.ProcessEnv>,
    private readonly search: Radare2SearchSettings,
  ) {}

  identity() {
    return RADARE2_PROVIDER_IDENTITY;
  }

  inspectAvailability(): ProviderAvailability {
    const command = this.environment.REA_R2_COMMAND ?? "radare2";
    const lookup = resolveProviderExecutable(
      command,
      this.environment,
      HOST_PLATFORM.platform,
    );
    return lookup.ok
      ? {
          status: "available",
          code: null,
          reason: null,
          diagnostics: { command: lookup.value, version_probed: false },
        }
      : {
          status: "unavailable",
          code: "executable_missing",
          reason: "Cannot resolve the selected radare2 executable.",
          remediation:
            "Set REA_R2_COMMAND to the radare2 executable and run r2rea doctor --provider radare2.",
          diagnostics: { command, lookup: lookup.error.kind },
        };
  }

  inspectTargetSupport(target: BinaryTarget): ProviderTargetSupport {
    const diagnostics = { format: target.format };
    // Never let an engine choose another slice from a universal container.
    if (
      target.kind !== "executable" ||
      !["elf", "pe", "mach-o"].includes(target.format)
    )
      return {
        status: "unsupported",
        code: "target_format_unsupported",
        reason:
          "Select a single ELF, PE or Mach-O image for radare2 native queries.",
        diagnostics,
      };
    return { status: "supported", code: null, reason: null, diagnostics };
  }

  capabilities(): readonly CapabilityDescriptor[] {
    const availability = this.inspectAvailability();
    return RADARE2_OPERATIONS.map((operation) => ({
      operation,
      provider: this.identity(),
      cachePolicy: "live",
      effects: {
        launchesProcess: true,
        mutatesArtifact: false,
        mayShowUi: false,
        mayAccessNetwork: true,
        mayWriteFilesystem: true,
        changesPermissions: false,
        requiresRoot: false,
      },
      limitations: [
        "radare2 discovers functions and references statically. Missing entries do not establish absence.",
      ],
      ...(availability.status === "available"
        ? { available: true, reason: null }
        : {
            available: false,
            reason: availability.reason,
            availabilityCode: availability.code,
            remediation: availability.remediation,
          }),
    }));
  }

  async resolveAnalysisProfile(
    _target: BinaryTarget,
    options?: AnalysisProfileResolutionOptions,
  ) {
    const signal = options?.signal;
    if (signal?.aborted) return err(cancelledBy("open_binary", signal));
    const inspection = await inspectRadare2Provider(this.environment, {
      includePlugins: false,
      ...(signal ? { signal } : {}),
    });
    if (signal?.aborted) return err(cancelledBy("open_binary", signal));
    const version = inspection.providerVersion;
    const failure = inspection.checks.find((check) => !check.ok);
    if (!version || failure)
      return err(
        new AnalysisCapabilityUnavailableError(
          "radare2",
          "open_binary",
          failure?.detail ?? "Unknown radare2 version.",
          {
            remediationAction:
              failure?.remediation ?? "Run r2rea doctor --provider radare2.",
          },
        ),
      );
    return ok({
      profile: createAnalysisProfile(
        { ...this.identity(), version },
        {
          command: this.environment.REA_R2_COMMAND ?? "radare2",
          analysis: "aaa",
          rcfiles: false,
          transport: "r2pipe2",
        },
      ),
    });
  }

  createClient(target: BinaryTarget, profile?: AnalysisProfileCommitment) {
    return new Radare2AnalysisClient(
      target,
      this.environment,
      profile,
      this.search,
    );
  }
}
