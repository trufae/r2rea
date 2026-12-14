import { createApktoolResourceAnalysisProvider } from "./apktool.js";
import { createAdbDeviceAnalysisProvider } from "./adb.js";
import type { RequestAnalysisPort } from "../ports/AnalysisProvider.js";
import type { ApktoolRequest } from "../domain/apktool/apktoolResourceAnalysis.js";
import type { FlutterRequest } from "../domain/flutter/flutterBuildAnalysis.js";
import type { PcapRequest } from "../domain/pcap/pcapAnalysis.js";
import type { AdbRequest } from "../domain/adb/adbDeviceAnalysis.js";
import type { UefiAnalysisPort } from "../ports/uefi/UefiAnalysisPort.js";
import type { OptionalProviderLoadFailures } from "../ports/OptionalObservationProviders.js";
import type { AnalysisSettingsReader } from "../domain/analysisSettings.js";
import { CapabilityScope } from "../application/CapabilityScope.js";
import type {
  CapabilityAvailabilityFacts,
  OptionalAvailabilityFeatures,
} from "../application/CapabilityAvailability.js";
import {
  CAPABILITY_DECLARATIONS,
  type CapabilityDeclarationId,
} from "./capabilityDeclarations.js";
import { createIl2cppMetadataService } from "./il2cpp.js";
import { ArtifactResourceScope } from "../resources/index.js";
import { createReverseEngineeringService } from "./reverseEngineering.js";
import type {
  ReverseEngineeringService,
  CommandProviderLaunchFailures,
} from "../application/reverse/ReverseEngineeringService.js";
import { Radare2SessionManager } from "../radare2/Radare2SessionManager.js";
import { createMachoFunctionStartsService } from "./binaryDiagnostics/machoFunctionStarts.js";
import { createPeOverlayService } from "./binaryDiagnostics/peOverlay.js";
import { createPeImportsService } from "./binaryDiagnostics/peImports.js";
import { createNativeExportsService } from "./binaryDiagnostics/nativeExports.js";
import { createPeResourcesService } from "./binaryDiagnostics/peResources.js";
import { createElfNotesService } from "./binaryDiagnostics/elfNotes.js";
import { createElfDebugLinkService } from "./binaryDiagnostics/elfDebugLink.js";
import { createElfUnwindRangesService } from "./binaryDiagnostics/elfUnwindRanges.js";
import { createElfDependenciesService } from "./binaryDiagnostics/elfDependencies.js";

import type { PacketCaptureService } from "../application/captures/PacketCaptureService.js";
import type { SignalRecordingService } from "../application/signals/SignalRecordingService.js";
import type { WasmArtifactService } from "../application/wasm/WasmArtifactService.js";
import type { ApkSignatureService } from "../application/apkSignature/ApkSignatureService.js";
import type { EvmInterfaceService } from "../application/evm/EvmInterfaceService.js";
import type { SqliteDatabaseService } from "../application/sqlite/SqliteDatabaseService.js";
import type { Il2cppMetadataService } from "../application/il2cpp/Il2cppMetadataService.js";
import type { GoBinaryService } from "../application/go/GoBinaryService.js";
import type { ElectronFuseService } from "../application/electron/ElectronFuseService.js";
import type { RustBinaryService } from "../application/rust/RustBinaryService.js";
import type { PythonPycService } from "../application/python/PythonPycService.js";
import type { BamlService } from "../application/managed/BamlService.js";
import type { ProtobufDescriptorsService } from "../application/managed/ProtobufDescriptorsService.js";
import type { ManagedFeatureInventoryService } from "../application/managed/ManagedFeatureInventoryService.js";
import type { DebPackageService } from "../application/deb/DebPackageService.js";
import type { NugetNupkgService } from "../application/nuget/NugetNupkgService.js";
import type { VsixPackageService } from "../application/vsix/VsixPackageService.js";
import type { OciImageLayoutService } from "../application/oci/OciImageLayoutService.js";
import type { YaraMatchesService } from "../application/yara/YaraMatchesService.js";
import type { BeamService } from "../application/erlang/BeamService.js";
import type { V8CodeCacheService } from "../application/v8CodeCache/V8CodeCacheService.js";
import type { MavenGradleMetadataService } from "../application/java/MavenGradleMetadataService.js";
import type { RecordedCrashService } from "../application/binaryDiagnostics/RecordedCrashService.js";
import type { BinaryLayoutService } from "../application/binaryDiagnostics/BinaryLayoutService.js";
import type { BrowserObservationPort } from "../ports/BrowserObservationPort.js";
import type { BrowserScenarioCapturePort } from "../ports/BrowserScenarioCapturePort.js";
import type { ElectronActiveObservationPort } from "../ports/javascript/ElectronActiveObservationPort.js";
import type { ElectronObservationPort } from "../ports/javascript/ElectronObservationPort.js";
import type { JavaScriptRuntimeObservationPort } from "../ports/javascript/JavaScriptRuntimeObservationPort.js";
import type { FridaInstrumentationPort } from "../ports/frida/FridaInstrumentationPort.js";
import type { WebModuleTraceService } from "../application/WebModuleTraceService.js";
import type { WebSourceLocationService } from "../application/WebSourceLocationService.js";
import type { WebRuntimeService } from "../application/WebRuntimeService.js";
import type { WebNetworkCaptureService } from "../application/WebNetworkCaptureService.js";
import type { JavaScriptRecoveryPort } from "../ports/javascript/JavaScriptRecoveryPort.js";
import type { FirmwareAnalysisPort } from "../ports/firmware/FirmwareAnalysisPort.js";
import type { AndroidAnalysisPort } from "../ports/android/AndroidAnalysisPort.js";
import type { JebAnalysisPort } from "../ports/jeb/JebAnalysisPort.js";
import type { BuildSettle } from "../application/desktop/DesktopBuildSettle.js";
import type { BuildComputerDefaults } from "../desktop/BuildComputerEnvironment.js";
import type { ComputerStartTiming } from "../desktop/AgentEnvComputer.js";

/** Typed injection inputs shared by a capability host, independent of transport. */
export interface CapabilityServiceOptions {
  readonly packetCapture?: PacketCaptureService;
  readonly signalRecording?: SignalRecordingService;
  readonly wasmArtifact?: WasmArtifactService;
  readonly apkSignature?: ApkSignatureService;
  readonly evmInterface?: EvmInterfaceService;
  readonly sqliteDatabase?: SqliteDatabaseService;
  readonly binaryLayout?: BinaryLayoutService;
  readonly goBinary?: GoBinaryService;
  readonly il2cppMetadata?: Il2cppMetadataService;
  readonly rustBinary?: RustBinaryService;
  readonly pythonPyc?: PythonPycService;
  readonly baml?: BamlService;
  readonly protobufDescriptors?: ProtobufDescriptorsService;
  readonly managedFeatureInventory?: ManagedFeatureInventoryService;
  readonly debPackage?: DebPackageService;
  readonly nugetNupkg?: NugetNupkgService;
  readonly vsixPackage?: VsixPackageService;
  readonly ociImageLayout?: OciImageLayoutService;
  readonly yaraMatches?: YaraMatchesService;
  readonly erlangBeam?: BeamService;
  readonly v8CodeCache?: V8CodeCacheService;
  readonly mavenGradleMetadata?: MavenGradleMetadataService;
  readonly electronFuses?: ElectronFuseService;
  readonly recordedCrash?: RecordedCrashService;
  readonly uefiAnalysis?: UefiAnalysisPort;
  readonly firmwareAnalysis?: FirmwareAnalysisPort;
  readonly javascriptRecovery?: JavaScriptRecoveryPort;
  readonly webModuleTrace?: WebModuleTraceService;
  readonly webSourceLocation?: WebSourceLocationService;
  readonly webRuntime?: WebRuntimeService;
  readonly webNetworkCapture?: WebNetworkCaptureService;
  readonly androidAnalysis?: AndroidAnalysisPort;
  readonly apktoolAnalysis?: RequestAnalysisPort<ApktoolRequest>;
  readonly pcapAnalysis?: RequestAnalysisPort<PcapRequest>;
  readonly flutterAnalysis?: RequestAnalysisPort<FlutterRequest>;
  readonly jebAnalysis?: JebAnalysisPort;
  readonly adbDeviceAnalysis?: RequestAnalysisPort<AdbRequest>;
  readonly browserObservation?: BrowserObservationPort;
  readonly browserScenarioCapture?: BrowserScenarioCapturePort;
  readonly electronObservation?: ElectronObservationPort;
  readonly optionalObservationProviderOwner?: "server" | "caller";
  readonly optionalProviderLoadFailures?: OptionalProviderLoadFailures;
  readonly electronActiveObservation?: ElectronActiveObservationPort;
  readonly javascriptRuntimeObservation?: JavaScriptRuntimeObservationPort;
  readonly fridaInstrumentation?: FridaInstrumentationPort;
  /** How build computers read an app until its files settle; the shipped timing on real time unless a test shortens or clocks it. */
  readonly desktopBuildSettle?: BuildSettle;
  /** Where build computers look for unset settings; the host's PATH and REA cache unless a test isolates them. */
  readonly desktopBuildDefaults?: BuildComputerDefaults;
  /** How long a build computer waits for its desktop to draw and how often its start reports progress; the shipped timing unless a test shortens it. */
  readonly desktopBuildStartTiming?: ComputerStartTiming;
  readonly reverseEngineering?: ReverseEngineeringService;
}

export interface CapabilityHostContext {
  readonly environment: Readonly<NodeJS.ProcessEnv>;
  readonly providerEnvironment: Readonly<NodeJS.ProcessEnv>;
  readonly settings: AnalysisSettingsReader;
  readonly options: CapabilityServiceOptions;
  readonly platform: NodeJS.Platform;
  readonly arch: NodeJS.Architecture;
}

interface CapabilityInstance<Value> {
  readonly value: Value;
  readonly close: () => Promise<void>;
  readonly ownership: "host" | "caller";
  readonly availability?: CapabilityAvailabilityFacts;
}

const capability =
  <Value>(
    create: (context: CapabilityHostContext) => Value,
    close: (value: Value) => Promise<void>,
    observe?: (
      context: CapabilityHostContext,
      value: Value,
    ) => CapabilityAvailabilityFacts,
    ownership: (context: CapabilityHostContext) => "host" | "caller" = () =>
      "host",
  ) =>
  (context: CapabilityHostContext): CapabilityInstance<Value> => {
    const value = create(context);
    return {
      value,
      close: () => close(value),
      ownership: ownership(context),
      ...(observe === undefined
        ? {}
        : { availability: observe(context, value) }),
    };
  };

const service = <Value extends { close(): Promise<void> }>(
  create: (context: CapabilityHostContext) => Value,
  observe?: (
    context: CapabilityHostContext,
    value: Value,
  ) => CapabilityAvailabilityFacts,
) => capability(create, (value) => value.close(), observe);

/** Each entry binds construction, ownership and observed availability once. */
const modules = {
  apktool: service(
    ({ environment, options, platform }) =>
      options.apktoolAnalysis ??
      createApktoolResourceAnalysisProvider(environment, platform),
    (_context, value) => ({
      probes: {
        apktoolAnalysisAvailability: (signal: AbortSignal) =>
          value.inspectAvailability(signal),
      },
    }),
  ),
  adbDevice: service(
    ({ environment, options, platform }) =>
      options.adbDeviceAnalysis ??
      createAdbDeviceAnalysisProvider(environment, platform),
    (_context, value) => ({
      probes: {
        adbAnalysisAvailability: (signal: AbortSignal) =>
          value.inspectAvailability(signal),
      },
    }),
  ),
  il2cppMetadata: service(
    ({ options }) => options.il2cppMetadata ?? createIl2cppMetadataService(),
  ),
  peResources: service(() => createPeResourcesService()),
  nativeExports: service(() => createNativeExportsService()),
  elfNotes: service(() => createElfNotesService()),
  elfDebugLink: service(() => createElfDebugLinkService()),
  elfUnwindRanges: service(() => createElfUnwindRangesService()),
  elfDependencies: service(() => createElfDependenciesService()),
  peOverlay: service(() => createPeOverlayService()),
  machoFunctionStarts: service(() => createMachoFunctionStartsService()),
  peImports: service(() => createPeImportsService()),
  artifactResources: service(() => new ArtifactResourceScope()),
  reverseEngineering: service(
    ({ providerEnvironment, options }) =>
      options.reverseEngineering ??
      createReverseEngineeringService(providerEnvironment),
    (_context, value) => ({
      observeCommandProviderFailures: () => value.observedLaunchFailures(),
    }),
  ),
  radare2Sessions: capability(
    ({ providerEnvironment }) => new Radare2SessionManager(providerEnvironment),
    (value) => value.closeAll(),
  ),
} satisfies Partial<
  Record<
    CapabilityDeclarationId,
    (context: CapabilityHostContext) => CapabilityInstance<unknown>
  >
>;

export type CapabilityServices = {
  readonly [Key in keyof typeof modules]: ReturnType<
    (typeof modules)[Key]
  >["value"];
};

/** Compose every service and its cleanup together, retaining precise typed ports. */
export const createCapabilityServices = (context: CapabilityHostContext) => {
  const scope = new CapabilityScope();
  const hostUnsupported: NonNullable<
    CapabilityAvailabilityFacts["hostUnsupported"]
  > = {};
  const optionalFeatures: NonNullable<
    CapabilityAvailabilityFacts["optionalFeatures"]
  > = {};
  const probes: NonNullable<CapabilityAvailabilityFacts["probes"]> = {};
  const failureObservers: (() => OptionalProviderLoadFailures)[] = [];
  const commandFailureObservers: (() => CommandProviderLaunchFailures)[] = [];
  const optionalFeatureObservers: (() => Partial<OptionalAvailabilityFeatures>)[] =
    [];
  const availability = { hostUnsupported, optionalFeatures };
  // This is a key-preserving map of a source-owned typed declaration, not an
  // external value parser or a generic operation dispatcher.
  const services = Object.fromEntries(
    Object.entries(modules).map(([id, create]) => {
      const instance = create(context);
      const declaration = CAPABILITY_DECLARATIONS[id as keyof typeof modules];
      if (declaration === undefined)
        throw new Error(`Undeclared capability ${id}`);
      Object.assign(
        availability.hostUnsupported,
        instance.availability?.hostUnsupported,
      );
      Object.assign(
        availability.optionalFeatures,
        instance.availability?.optionalFeatures,
      );
      Object.assign(probes, instance.availability?.probes);
      const observeFailure = instance.availability?.observeProviderLoadFailures;
      if (observeFailure !== undefined) failureObservers.push(observeFailure);
      const observeCommandFailure =
        instance.availability?.observeCommandProviderFailures;
      if (observeCommandFailure !== undefined)
        commandFailureObservers.push(observeCommandFailure);
      const observeOptional = instance.availability?.observeOptionalFeatures;
      if (observeOptional !== undefined)
        optionalFeatureObservers.push(observeOptional);
      return [
        id,
        instance.ownership === "host"
          ? scope.own(id, instance.value, instance.close)
          : instance.value,
      ];
    }),
  ) as CapabilityServices;
  return {
    services,
    availability,
    probes,
    observeProviderLoadFailures: (): OptionalProviderLoadFailures =>
      Object.assign({}, ...failureObservers.map((observe) => observe())),
    observeCommandProviderFailures: (): CommandProviderLaunchFailures =>
      Object.assign({}, ...commandFailureObservers.map((observe) => observe())),
    observeOptionalFeatures: (): Partial<OptionalAvailabilityFeatures> =>
      Object.assign(
        {},
        ...optionalFeatureObservers.map((observe) => observe()),
      ),
    createArtifactPathInspection: async () => {
      const { createArtifactPathInspection } =
        await import("./artifactSession.js");
      return createArtifactPathInspection(
        context.providerEnvironment,
        context.platform,
        context.settings,
      );
    },
    close: () => scope.close(),
  };
};
