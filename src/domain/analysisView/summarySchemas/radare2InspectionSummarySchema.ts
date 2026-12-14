import { z } from "zod";
import { artifactSchema, summaryViewResultBase } from "../analysisViewBase.js";
import {
  commandSummaryContext,
  radare2InspectionCommandSummarySchema,
} from "../commandObservationView.js";

export const radare2InspectionSummaryViewResultSchema = z.strictObject({
  ...summaryViewResultBase,
  ...commandSummaryContext,
  parent_operation: z.literal("inspect_with_radare2"),
  artifact: artifactSchema.nullable(),
  summary: radare2InspectionCommandSummarySchema,
});
