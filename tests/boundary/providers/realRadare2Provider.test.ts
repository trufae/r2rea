import { writeApplicationZip } from "../../support/applicationSessionFixture.js";
import pino from "pino";
import { createBinarySession } from "../../../src/composition/binary.js";
import { parseConfig } from "../../../src/config/parseConfig.js";
import { commandObservationSchema } from "../../../src/domain/commandObservation.js";
import { parseEvidence } from "../../../src/domain/evidence.js";
import { buildManagedPeFixture } from "../../../src/dotnet/ManagedPe.fixture.js";
import { forensicExt2 } from "../../fixtures/forensicExt2.js";
import { minimalElfImage } from "../../fixtures/nativeHeaders.js";
import { createTestTempFile } from "../../fixtures/temporaryDirectory.js";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { promisify } from "node:util";
import { gzipSync } from "node:zlib";

import { describe, expect, it } from "vitest";

import { TestReverseEngineeringService } from "../../support/reverseEngineeringService.js";
import { cliTest } from "../../support/cli/cliFixture.js";
import { Radare2SessionManager } from "../../../src/radare2/Radare2SessionManager.js";
import {
  inspectRadare2Provider,
  parseRadare2Version,
} from "../../../src/radare2/Radare2Doctor.js";

const execFileAsync = promisify(execFile);

const probeRadare2 = async (): Promise<string | null> => {
  try {
    const { stdout } = await execFileAsync("radare2", ["-version"], {
      timeout: 10_000,
    });
    const version = parseRadare2Version(stdout);
    if (version === null) return null;
    const [major = 0, minor = 0] = version.split(".").map(Number);
    if (major < 5 || (major === 5 && minor < 9)) return null;
    return version;
  } catch {
    return null;
  }
};

const version = await probeRadare2();
// CI sets REA_R2_REQUIRED=1 so the lane fails loudly instead of silently
// skipping when the engine probe cannot establish a usable version.
const required = process.env.REA_R2_REQUIRED === "1";
if (required && version === null)
  throw new Error(
    "REA_R2_REQUIRED is set but no usable radare2 >= 5.9 was found",
  );

describe.skipIf(version === null)(
  `real radare2 provider (${version ?? "unavailable"})`,
  () => {
    cliTest(
      "identifies native headers and reads managed classes and CIL",
      async ({ cli }) => {
        const environment = { ...process.env, REA_R2_COMMAND: "radare2" };
        const inspect = async (path: string, ...selection: string[]) => {
          const result = await cli.run({
            arguments: ["inspect-with-radare2", path, ...selection, "--json"],
            environment,
          });
          expect(result.exitCode, result.stderr).toBe(0);
          const evidence = parseEvidence(result.json);
          expect(evidence.provider.id).toBe("radare2");
          const observation = commandObservationSchema.parse(
            evidence.normalized_result,
          );
          expect(observation).toMatchObject({
            exit_code: 0,
            completion_status: "complete",
            output_truncated: false,
          });
          return { evidence, stdout: observation.stdout };
        };
        const headers = await inspect(process.execPath, "file_headers");
        expect(JSON.parse(headers.stdout).arch).toMatch(/\S/u);

        const bytes = buildManagedPeFixture({
          ilBody: Buffer.from([0x06, 0x2a]),
        });
        const path = await createTestTempFile(
          "rea-r2-cli-",
          "fixture.dll",
          bytes,
        );
        const classes = await inspect(path, "classes");
        expect(classes.evidence.subject).toMatchObject({
          identity: {
            sha256: createHash("sha256").update(bytes).digest("hex"),
          },
        });
        const method = JSON.parse(classes.stdout)
          .find(
            (entry: { classname: string }) =>
              entry.classname === "Fixture.Program",
          )
          ?.methods?.find((entry: { name: string }) => entry.name === "Main");
        expect(method).toMatchObject({ lang: "cil", addr: expect.any(Number) });
        expect(Number.isSafeInteger(method.addr)).toBe(true);

        const address = "0x" + method.addr.toString(16);
        const body = await inspect(path, "disassemble", "--symbol", address);
        expect(JSON.parse(body.stdout)).toMatchObject({
          addr: method.addr,
          ops: [{ opcode: "ret" }],
        });
        const doctor = await inspectRadare2Provider(environment, {
          includePlugins: true,
        });
        const plugins = doctor.checks.find(({ name }) => name === "plugins")
          ?.details?.plugins;
        if (
          Array.isArray(plugins) &&
          plugins.some(
            (plugin) =>
              plugin !== null &&
              typeof plugin === "object" &&
              !Array.isArray(plugin) &&
              plugin.name === "pdq" &&
              plugin.status === "loaded",
          )
        ) {
          const source = await inspect(
            path,
            "csharp_method",
            "--address",
            address,
          );
          expect(source.stdout).toMatch(/\bvoid\s+Main\s*\(\s*\)/u);
          expect(source.stdout).toMatch(/\breturn\s*;/u);
        }
      },
    );

    it("returns JSON binary information through the one-shot command", async () => {
      const service = new TestReverseEngineeringService();
      const result = await service.executeRadare2Command({
        path: process.execPath,
        command: "ij",
      });
      expect(result.ok).toBe(true);
      if (!result.ok) return;
      expect(result.value.provider.id).toBe("radare2");
      expect(result.value.normalized_result).toMatchObject({
        exit_code: 0,
        completion_status: "complete",
      });
      expect(
        String((result.value.normalized_result as { stdout?: string }).stdout),
      ).toContain('"core"');
    });

    it("reads equivalent XML and binary property lists", async (ctx) => {
      const { stdout } = await execFileAsync(
        "radare2",
        ["-NN", "-nq", "-e", "scr.color=0", "-c", "pF?", "-"],
        { timeout: 10_000 },
      );
      if (!stdout.includes("XML or binary plist"))
        return ctx.skip("radare2 lacks XML plist support");
      const service = new TestReverseEngineeringService();
      try {
        for (const data of [
          Buffer.from(
            '<plist version="1.0"><dict><key>App</key><string>R2</string></dict></plist>',
          ),
          Buffer.from(
            "62706c6973743030d1010253417070525232080b0f0000000000000101000000000000000300000000000000000000000000000012",
            "hex",
          ),
        ]) {
          const path = await createTestTempFile(
            "r2rea-plist-",
            "Info.plist",
            data,
          );
          const result = await service.inspectWithRadare2({
            path,
            operation: "plist",
          });
          if (!result.ok) throw result.error;
          const capture = commandObservationSchema.parse(
            result.value.normalized_result,
          );
          expect(capture.completion_status).toBe("complete");
          expect(JSON.parse(capture.stdout)).toEqual({ App: "R2" });
        }
      } finally {
        await service.close();
      }
    });

    it("reads the same compiled XML by itself and inside an APK", async () => {
      // Minimal UTF-8 pool and a single <x/> element, from r2's AXML fixtures.
      const content = Buffer.from(
        "030008006800000001001c002400000001000000000000000001000020000000000000000000000001017800020110002400000001000000ffffffffffffffff00000000140014000000000000000000030110001800000001000000ffffffffffffffff00000000",
        "hex",
      );
      const name = "AndroidManifest.xml";
      const file = await createTestTempFile("r2rea-manifest-", name, content);
      const apk = await writeApplicationZip("r2rea-apk-", "test app;1.apk", [
        { path: name, content },
      ]);
      const service = new TestReverseEngineeringService();
      try {
        for (const [path, operation] of [
          [file, "android_manifest"],
          [apk, "apk_manifest"],
        ] as const) {
          const result = await service.inspectWithRadare2({ path, operation });
          if (!result.ok) throw result.error;
          const capture = commandObservationSchema.parse(
            result.value.normalized_result,
          );
          expect(capture).toMatchObject({
            completion_status: "complete",
            artifact_changed: false,
          });
          expect(JSON.parse(capture.stdout)).toEqual({ x: {}, child: [] });
        }
      } finally {
        await service.close();
      }
    });

    it("reports missing APK members and malformed binary manifests as failed reads", async () => {
      const apk = await writeApplicationZip("r2rea-apk-", "missing.apk", [
        { path: "assets/file.txt", content: "test" },
      ]);
      const manifest = await createTestTempFile(
        "r2rea-axml-",
        "AndroidManifest.xml",
        Buffer.from("bad"),
      );
      const service = new TestReverseEngineeringService();
      try {
        for (const [path, operation] of [
          [apk, "apk_manifest"],
          [manifest, "android_manifest"],
        ] as const) {
          const result = await service.inspectWithRadare2({ path, operation });
          if (!result.ok) throw result.error;
          const capture = commandObservationSchema.parse(
            result.value.normalized_result,
          );
          expect(capture).toMatchObject({
            completion_status: "rejected",
            stdout: "",
            artifact_changed: false,
          });
          expect(capture.stderr).toContain(capture.refusal!.line);
        }
      } finally {
        await service.close();
      }
    });

    it("reports EVM calldata types and storage reads from raw runtime bytes", async (ctx) => {
      const { stdout: help } = await execFileAsync(
        "radare2",
        ["-NN", "-nq", "-e", "scr.color=0", "-c", "aeE?", "-"],
        { timeout: 10_000 },
      );
      if (!help.includes("aeE[j]"))
        return ctx.skip("radare2 lacks EVM interface inference");
      const path = await createTestTempFile(
        "r2rea-evm-",
        "runtime.bin",
        Buffer.from(
          "34156008575f5ffd5b" + // Reject nonzero CALLVALUE.
            "5f3560e01c63aabbccdd14601857005b" + // Selector dispatch.
            "60043563ffffffff60e01b1650" + // High four bytes of argument zero.
            "60243560443505505f545000", // SDIV of the next two words, then SLOAD.
          "hex",
        ),
      );
      const service = new TestReverseEngineeringService();
      try {
        const result = await service.inspectWithRadare2({
          path,
          operation: "evm_interface",
        });
        if (!result.ok) throw result.error;
        const capture = commandObservationSchema.parse(
          result.value.normalized_result,
        );
        expect(capture).toMatchObject({
          completion_status: "complete",
          artifact_changed: false,
          output_truncated: false,
        });
        expect(JSON.parse(capture.stdout)).toMatchObject({
          partial: false,
          functions: [
            {
              selector: "0xaabbccdd",
              offset: 24,
              arguments: ["bytes4", "int256", "int256"],
              state_mutability: "view",
              partial: false,
            },
          ],
        });
      } finally {
        await service.close();
      }
    });

    it("locates an embedded gzip stream by its unaligned file offset", async () => {
      const prefix = Buffer.from("notes");
      const path = await createTestTempFile(
        "r2rea-regions-",
        "sample.bin",
        Buffer.concat([prefix, gzipSync("hello")]),
      );
      const service = new TestReverseEngineeringService();
      try {
        const result = await service.inspectWithRadare2({
          path,
          operation: "file_regions",
        });
        if (!result.ok) throw result.error;
        const capture = commandObservationSchema.parse(
          result.value.normalized_result,
        );
        expect(capture).toMatchObject({
          completion_status: "complete",
          artifact_changed: false,
          output_truncated: false,
        });
        const hits: unknown = JSON.parse(capture.stdout);
        expect(hits).toContainEqual(
          expect.objectContaining({
            offset: prefix.length,
            info: expect.stringMatching(/gzip/iu),
          }),
        );
      } finally {
        await service.close();
      }
    });

    it("separates live bytes, slack, reusable fragments and checked recovery in a prefixed ext2 image", async (ctx) => {
      const { stdout: help } = await execFileAsync(
        "radare2",
        ["-NN", "-nq", "-e", "scr.color=0", "-c", "mg?", "-"],
        { timeout: 10_000 },
      );
      if (!help.includes("mgxj"))
        return ctx.skip("radare2 lacks paged filesystem recovery");
      const { bytes, file_offset } = forensicExt2();
      const path = await createTestTempFile(
        "r2rea-forensics-",
        "image.bin",
        bytes,
      );
      const service = new TestReverseEngineeringService();
      const inspect = async (
        operation: string,
        options: Record<string, unknown>,
        completion_status = "complete",
      ) => {
        const result = await service.inspectWithRadare2({
          path,
          file_offset,
          filesystem: "ext2",
          operation,
          ...options,
        });
        if (!result.ok) throw result.error;
        const capture = commandObservationSchema.parse(
          result.value.normalized_result,
        );
        expect(capture).toMatchObject({
          completion_status,
          artifact_changed: false,
          output_truncated: false,
        });
        return capture;
      };
      const view = async (
        operation: string,
        options: Record<string, unknown>,
      ): Promise<unknown> =>
        JSON.parse((await inspect("filesystem_" + operation, options)).stdout);
      const carve = (area: string, text: string) =>
        view("carve", { area, pattern_hex: Buffer.from(text).toString("hex") });
      try {
        expect(await view("deleted", {})).toMatchObject([
          { name: "gone", id: 12, deleted: true, size: 2052 },
        ]);
        expect(await view("owners", { disk_offset: 8199 })).toEqual({
          offset: 8199,
          live: ["/image/live"],
          deleted: ["/image/gone"],
        });
        expect(await view("ranges", { range_state: "slack" })).toMatchObject({
          status: "complete",
          ranges: [{ logical: 8196, physical: 8203, size: 1020, flags: 258 }],
        });
        expect(await carve("slack", "SLACK")).toMatchObject([{ addr: 8203 }]);
        expect(await carve("slack", "live")).toEqual([]);
        expect(await carve("deleted", "live")).toEqual([]);
        expect(await carve("deleted", "TAIL")).toMatchObject([{ addr: 11271 }]);
        expect(
          await view("recover", { entry: "12", member_offset: 1020 }),
        ).toEqual({
          status: "error",
          flags: 13,
          complete: false,
          size: 2052,
          available: 1024,
          offset: 1020,
          hex: "4c415354",
        });
        const beyond = await inspect(
          "filesystem_recover",
          { entry: "12", member_offset: 1025 },
          "rejected",
        );
        expect(beyond.refusal?.line).toContain("exceeds recoverable prefix");
        const journal = await inspect("filesystem_journal", {}, "rejected");
        expect(journal.refusal?.line).toContain(
          "Cannot read the filesystem journal",
        );
      } finally {
        await service.close();
      }
    });

    it("reads WebAssembly exports and disassembly through the fixed radare2 inspection views", async () => {
      // A one-function WebAssembly module exporting an addition. No external
      // toolchain or file extension is needed to identify the format.
      const bytes = Buffer.from(
        "0061736d0100000001070160027f7f017f030201000707010361646400000a09010700200020016a0b",
        "hex",
      );
      const path = await createTestTempFile("r2rea-wasm-", "module.bin", bytes);
      const service = new TestReverseEngineeringService();
      try {
        for (const operation of ["exports", "disassemble"]) {
          const result = await service.inspectWithRadare2({ path, operation });
          if (!result.ok) throw result.error;
          expect(result.value.provider.id).toBe("radare2");
          expect(result.value.subject?.local_path).toBe(path);
          const { stdout } = result.value.normalized_result as {
            stdout: string;
          };
          const data: unknown = JSON.parse(stdout);
          if (operation === "exports")
            expect(data).toContainEqual(
              expect.objectContaining({ name: "add" }),
            );
          else expect(data).toMatchObject({ ops: expect.any(Array) });
        }
        expect(
          (
            await service.inspectWithRadare2({
              path,
              operation: "disassemble",
              symbol: "invalid;selector",
            })
          ).ok,
        ).toBe(false);
      } finally {
        await service.close();
      }
    });
    it("maps file offset zero at a caller-selected raw address", async () => {
      const service = new TestReverseEngineeringService();
      const result = await service.executeRadare2Command({
        path: process.execPath,
        command: "omj",
        base_address: "0x2000",
        asm_arch: "arm",
        asm_bits: 32,
      });
      if (!result.ok) throw result.error;
      const { stdout } = result.value.normalized_result as { stdout: string };
      expect(JSON.parse(stdout)).toContainEqual(
        expect.objectContaining({ from: 8192, delta: 0 }),
      );
    });

    it("uses radare2 for native queries on a single read-only session", async () => {
      // Tiny ELF64 PT_LOAD with a single return instruction, never executed.
      const bytes = minimalElfImage(121);
      bytes.writeBigUInt64LE(0x400078n, 24);
      bytes.writeBigUInt64LE(64n, 32);
      bytes.writeUInt16LE(56, 54);
      bytes.writeUInt16LE(1, 56);
      bytes.writeUInt32LE(1, 64);
      bytes.writeUInt32LE(5, 68);
      bytes.writeBigUInt64LE(0x400000n, 80);
      bytes.writeBigUInt64LE(0x400000n, 88);
      bytes.writeBigUInt64LE(BigInt(bytes.length), 96);
      bytes.writeBigUInt64LE(BigInt(bytes.length), 104);
      bytes.writeBigUInt64LE(4096n, 112);
      bytes[120] = 0xc3;
      const path = await createTestTempFile(
        "rea-native-radare2-",
        "sample.elf",
        bytes,
      );
      const config = parseConfig({});
      if (!config.ok) throw config.error;
      const session = createBinarySession(
        config.value,
        pino({ level: "silent" }),
        process.env,
      );
      try {
        const opened = await session.open(path);
        if (!opened.ok) throw opened.error;
        const address = "0x400078";
        const offset = await session.execute("address_to_file_offset", {
          address,
        });
        if (!offset.ok) throw offset.error;
        expect(offset.value.result).toEqual({ address, file_offset: 120 });
        const bytesAtEntry = await session.execute("read_bytes", {
          address,
          length: 1,
        });
        if (!bytesAtEntry.ok) throw bytesAtEntry.error;
        expect(bytesAtEntry.value.result).toMatchObject({
          bytes_hex: "c3",
          complete: true,
        });
        expect(
          (await session.execute("read_bytes", { address, length: 2 })).ok,
        ).toBe(false);
        const insn = await session.execute("inspect_native_instruction", {
          address,
        });
        if (!insn.ok) throw insn.error;
        expect(insn.value.result).toMatchObject({
          address,
          bytes: "c3",
          flow: { kind: "return" },
        });
        const call = await session.execute("resolve_native_call_targets", {
          address,
        });
        if (!call.ok) throw call.error;
        expect(call.value.result).toMatchObject({
          call_site: address,
          status: "not-call",
          targets: [],
        });
        const image = await session.execute("inspect_native_load_image", {});
        if (!image.ok) throw image.error;
        expect(image.value.result).toMatchObject({
          image_base: "0x400000",
          entry_points: [address],
          mappings: [
            expect.objectContaining({
              start: "0x400000",
              end: "0x400078",
              length: 121,
              file_offset: 0,
            }),
          ],
        });
        const ranges = await session.execute("list_segments", {});
        if (!ranges.ok) throw ranges.error;
        expect(ranges.value.result).toContainEqual(
          expect.objectContaining({
            start: "0x400000",
            end: "0x400079",
            executable: true,
          }),
        );
        const functions = await session.execute("list_procedures", {});
        if (!functions.ok) throw functions.error;
        expect(functions.value.provider).toMatchObject({
          id: "radare2",
          version,
        });
        expect(functions.value.result).toContainEqual(
          expect.objectContaining({ address: "0x400078" }),
        );
        const docs = await session.execute("list_documents", {});
        if (!docs.ok) throw docs.error;
        expect(docs.value.result).toEqual([path]);
        for (const operation of [
          "list_names",
          "list_strings",
          "search_strings",
          "xrefs",
        ] as const) {
          const result = await session.execute(
            operation,
            operation === "search_strings"
              ? { pattern: "missing" }
              : operation === "xrefs"
                ? { address }
                : {},
          );
          if (!result.ok) throw result.error;
          expect(result.value.result).toBeInstanceOf(Array);
        }
        const name = await session.execute("address_name", { address });
        if (!name.ok) throw name.error;
        expect(functions.value.result).toContainEqual({
          address,
          value: name.value.result,
        });
        const fn = { procedure: address };
        for (const direction of ["incoming", "outgoing"]) {
          const result = await session.execute("procedure_references", {
            ...fn,
            direction,
          });
          if (!result.ok) throw result.error;
          expect(result.value.result).toMatchObject({
            direction,
            procedure: { address },
            references: expect.any(Array),
          });
        }
        for (const operation of [
          "procedure_info",
          "read_function_instructions",
          "analyze_function",
          "procedure_address",
          "procedure_assembly",
          "procedure_pseudo_code",
          "procedure_callers",
          "procedure_callees",
        ] as const) {
          const result = await session.execute(operation, fn);
          if (!result.ok) throw result.error;
          expect(result.value.analysisProfile?.digest).toBe(
            functions.value.analysisProfile?.digest,
          );
          if (operation === "procedure_pseudo_code") {
            const fromFile = await session.execute(operation, {
              procedure: "file-offset:0x78",
            });
            if (!fromFile.ok) throw fromFile.error;
            expect(fromFile.value.result).toEqual(result.value.result);
            for (const procedure of [
              "file-offset:0x79",
              "file-offset:0x0",
              "file-offset:bad",
            ]) {
              expect((await session.execute(operation, { procedure })).ok).toBe(
                false,
              );
            }
          }
          if (operation === "read_function_instructions")
            expect(result.value.result).toMatchObject({
              instructions: [expect.stringContaining("ret")],
            });
        }
        const owner = await session.execute("resolve_containing_procedure", {
          address: fn.procedure,
        });
        if (!owner.ok) throw owner.error;
        expect(owner.value.result).toMatchObject({
          found: true,
          procedure: { address: fn.procedure },
        });
        const invalid = await session.execute("procedure_address", {
          procedure: "0x400078;?e unexpected",
        });
        expect(invalid.ok).toBe(false);
        const searched = await session.execute("search_procedures", {
          pattern: ".+",
          mode: "regex",
        });
        if (!searched.ok) throw searched.error;
        expect(searched.value.result).toEqual(functions.value.result);
      } finally {
        const closed = await session.close();
        if (!closed.ok) throw closed.error;
      }
    });

    it("answers session commands over the r2pipe2 protocol", async () => {
      const manager = new Radare2SessionManager();
      const started = await manager.start({ path: process.execPath });
      expect(started.ok).toBe(true);
      if (!started.ok) return;
      const sessionId = started.value.session_id;
      try {
        const echo = await manager.execute(sessionId, "?e marker-probe");
        expect(echo.ok).toBe(true);
        if (echo.ok) {
          expect(echo.value.result.output).toContain("marker-probe");
          expect(echo.value.result.command_error).toBe(false);
        }
        const listed = await manager.execute(sessionId, "aflj");
        expect(listed.ok).toBe(true);
        if (listed.ok)
          expect(JSON.parse(listed.value.result.output)).toEqual(
            expect.any(Array),
          );
      } finally {
        const closed = await manager.close(sessionId);
        expect(closed.ok).toBe(true);
      }
    });
  },
);
