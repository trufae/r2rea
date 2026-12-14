import type { McpToolFamilies } from "./mcpToolFamilies.js";
import type { LogLevel } from "./processStart.js";
import type { ReferenceSourcePolicy } from "../domain/referenceSourcePolicy.js";
import type { AnalysisProviderSelector } from "../domain/providerSelection.js";

import type { McpToolCatalogProfile } from "./mcpToolCatalogProfile.js";
import type { McpToolsListPageBudget } from "./mcpToolsListPageBudget.js";
import type { RegexMatchingDeadline } from "./regexMatchingDeadline.js";
import type { RegexWorkerHeapRequest } from "./regexWorkerHeapRequest.js";
import type { ConfigurationError } from "../domain/configurationErrors.js";
import type { AnalysisSettingId } from "../domain/analysisSettings.js";
import type { McpOutputSchemaProfile } from "../contracts/mcpSchemaPresentation.js";

export interface AppConfig {
  readonly mcpToolFamilies?: readonly McpToolFamilies[number][];
  readonly mcpMaxResponseBytes?: number;
  readonly mcpMaxInputElements?: number;
  /** Selected tools/list page budget; absent keeps the default page. */
  readonly mcpToolsListPageBudget?: McpToolsListPageBudget;
  readonly mcpOutputSchemaProfile?: McpOutputSchemaProfile;
  readonly mcpToolCatalogProfile?: McpToolCatalogProfile;
  readonly analysisProvider: AnalysisProviderSelector;
  readonly targetPath: string | undefined;
  readonly logLevel: LogLevel;
  readonly referenceSourcePolicy: ReferenceSourcePolicy;
  /** Supervised ECMAScript matching deadline resolved at startup. */
  readonly regexMatchingDeadline: RegexMatchingDeadline;
  /** Regex worker old-generation request resolved at startup. */
  readonly regexWorkerHeapRequest: RegexWorkerHeapRequest;
  /**
   * Malformed runtime launch seeds. The numeric fields keep a placeholder so
   * startup can spread this object; the operation view rejects the seed unless
   * a snapshot override is active.
   */
  readonly invalidRuntimeSeeds?: Readonly<
    Partial<Record<AnalysisSettingId, ConfigurationError>>
  >;
}
