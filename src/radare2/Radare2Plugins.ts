import { z } from "zod";
import type { DoctorProviderCheck } from "../ports/DoctorProviderInspection.js";
import { execFileOutput } from "../process/ExecFileOutput.js";

const modules = z.array(z.object({ name: z.string().min(1) }));
const inventory = z.tuple([modules, z.object({ bin: modules }), modules]);

const decompilers = z.object({ decompilers: z.array(z.string().min(1)) });

// The inventories have distinct namespaces. A loader alone does not
// establish that the corresponding core commands are installed.
const plugins = [
  ["r2hexpat", "hexpat", null, "Custom .hexpat patterns"],
  ["r2yara", "yara", null, "YARA rule inventory and local file matches"],
  ["r2flutter", "r2flutter", null, "Flutter / Dart AOT"],
  ["r2hermes", "core_hbc", "hbc.bin", "React Native / Hermes bytecode"],
  ["r2unity", "r2unity", "r2unity", "Unity / IL2CPP"],
  ["r2garlic", "r2garlic", "dex", "Android DEX / Dalvik"],
  ["r2decomp", "decomp", null, "x86-64 / ARM64 pseudocode"],
  ["r2zword", "r2zword", null, "Native pseudocode"],
  ["pdq", "pdq", null, "ESIL pseudocode and C# reconstruction for CIL"],
  ["r2revng", "revng", null, "rev.ng pseudocode"],
] as const;

const filePlugins = [
  ["gguf", "gguf", "GGUF model metadata"],
  ["qjs", "qjs", "QuickJS bytecode"],
  ["r2-lua53", "lua53", "Lua 5.3 bytecode"],
] as const;
const ioPlugins = [
  ["r2frida", "frida", "Live process I/O (inventory only)"],
  ["io-ewf", "ewf", "EWF disk images (inventory only)"],
] as const;

// Older engines may omit an optional listing or print usage text. Keep
// observations from the other registries when that happens.
function optionalListing(line: string): unknown {
  try {
    return JSON.parse(line);
  } catch {
    return null;
  }
}

export const readRadare2Inventory = async (
  executable: string,
  environment: Readonly<NodeJS.ProcessEnv>,
  signal?: AbortSignal,
): Promise<string> => {
  const { stdout } = await execFileOutput(
    executable,
    [
      "-N",
      "-q",
      "-c",
      "Lcj",
      "-c",
      "iLj",
      "-c",
      "oLj",
      "-c",
      "Lmj",
      "-c",
      "LDj",
      "-",
    ],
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
    const [core, { bin }, io] = inventory.parse(
      lines.slice(0, 3).map((line): unknown => JSON.parse(line)),
    );
    const optional = lines.slice(3).map(optionalListing);
    const unique = <T>(schema: z.ZodType<T>) => {
      const matches = optional
        .map((value) => schema.safeParse(value))
        .filter((match) => match.success);
      return matches.length === 1 ? matches[0]?.data : undefined;
    };
    const filesystems = unique(modules);
    const commands = unique(decompilers);
    const corePlugins = plugins.map(([name, command, loader, target]) => {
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
    const entries = [
      ...corePlugins,
      ...filePlugins.map(([name, loader, target]) => {
        const loaded = bin.some((item) => item.name === loader);
        return {
          name,
          target,
          status: loaded ? "loaded" : "not listed",
          bin: loaded,
        };
      }),
      ...ioPlugins.map(([name, plugin, target]) => {
        const loaded = io.some((item) => item.name === plugin);
        return {
          name,
          target,
          status: loaded ? "loaded" : "not listed",
          io: loaded,
        };
      }),
      ...(["squash", "squashfs"] as const).map((plugin) => {
        const loaded =
          filesystems?.some((item) => item.name === plugin) ?? null;
        return {
          name: plugin === "squash" ? "fs-squash" : "squashfs",
          target: "SquashFS filesystems",
          status:
            loaded === null ? "unknown" : loaded ? "loaded" : "not listed",
          fs: loaded,
        };
      }),
    ];
    return {
      ...advisory,
      detail:
        "Optional plugins — " +
        entries.map(({ name, status }) => name + " " + status).join(", "),
      details: {
        plugins: entries,
        decompilers: commands?.decompilers ?? null,
      },
    };
  } catch {
    // A failed optional query says nothing about either plugin absence or
    // the availability of the engine, which has its own version check.
    return {
      ...advisory,
      detail:
        "Optional plugin support is unknown. radare2 did not return a readable plugin list.",
      details: { plugins: null, decompilers: null },
    };
  }
};
