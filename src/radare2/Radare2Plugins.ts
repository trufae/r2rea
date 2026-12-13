import { z } from "zod";
import type { DoctorProviderCheck } from "../ports/DoctorProviderInspection.js";
import { execFileOutput } from "../process/ExecFileOutput.js";

const modules = z.array(z.object({ name: z.string().min(1) }));
const inventory = z.tuple([modules, z.object({ bin: modules })]);

// The two inventories have distinct namespaces. A loader alone does not
// establish that the corresponding core commands are installed.
const plugins = [
  ["r2hexpat", "hexpat", null, "ImHex patterns"],
  ["r2flutter", "r2flutter", null, "Flutter / Dart AOT"],
  ["r2hermes", "core_hbc", "hbc.bin", "React Native / Hermes bytecode"],
  ["r2unity", "r2unity", "r2unity", "Unity / IL2CPP"],
] as const;

export const readRadare2Inventory = async (
  executable: string,
  environment: Readonly<NodeJS.ProcessEnv>,
  signal?: AbortSignal,
): Promise<string> => {
  const { stdout } = await execFileOutput(
    executable,
    ["-N", "-q", "-c", "Lcj", "-c", "iLj", "-"],
    {
      env: { ...environment },
      timeout: 10_000,
      stopSignal: "SIGTERM",
      maxBuffer: 1024 * 1024,
      ...(signal === undefined ? {} : { signal }),
    },
  );
  return stdout;
};

export const inspectRadare2Plugins = async (
  read: () => Promise<string>,
): Promise<DoctorProviderCheck> => {
  const advisory = {
    name: "plugins",
    ok: true,
    code: null,
    classification: "healthy",
    remediation: null,
  } as const;
  try {
    const lines = (await read()).trim().split(/\r?\n/u);
    const [core, { bin }] = inventory.parse(
      lines.map((line): unknown => JSON.parse(line)),
    );
    const entries = plugins.map(([name, command, loader, target]) => {
      const coreLoaded = core.some((item) => item.name === command);
      const binLoaded =
        loader === null ? null : bin.some((item) => item.name === loader);
      const status =
        coreLoaded && binLoaded !== false
          ? "loaded"
          : coreLoaded || binLoaded === true
            ? "partial"
            : "not listed";
      return { name, target, status, core: coreLoaded, bin: binLoaded };
    });
    return {
      ...advisory,
      detail:
        "Optional plugins — " +
        entries.map(({ name, status }) => name + " " + status).join(", "),
      details: { plugins: entries },
    };
  } catch {
    // A failed optional query says nothing about either plugin absence or
    // the availability of the engine, which has its own version check.
    return {
      ...advisory,
      detail:
        "Optional plugin support is unknown. radare2 did not return a readable core and binary plugin list.",
      details: { plugins: null },
    };
  }
};
