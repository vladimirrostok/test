import { z } from "zod";

export const ArtifactTypeSchema = z.enum([
  "ip",
  "domain",
  "email",
  "handle",
  "alias",
  "wallet",
  "url",
  "other",
]);

export type ArtifactType = z.infer<typeof ArtifactTypeSchema>;

export const SourceTypeSchema = z.enum([
  "ip",
  "ipv4",
  "ipv6",
  "domain",
  "email",
  "handle",
  "alias",
  "wallet",
  "url",
  "other",
]);

export type SourceType = z.infer<typeof SourceTypeSchema>;

export const RawFindingSchema = z.object({
  // Required source identifier. Duplicate IDs are allowed; normalized records get unique UIDs.
  id: z.string().trim().min(1, "ID is required"),
  // One case ID, several case IDs, or no case assignment.
  caseId: z.union([z.string(), z.array(z.string()), z.null()]).optional(),
  // Required observed value; missing, blank, or non-string values fail validation.
  entity: z.string().trim().min(1, "Entity is required"),
  // Required known category; trim and case differences are normalized.
  type: z.string().trim().toLowerCase().pipe(SourceTypeSchema),
  // Optional source location; malformed or unsafe URLs are flagged by normalization.
  sourceUrl: z.string().nullish(),
  // Optional date text or epoch number.
  observedAt: z.union([z.string(), z.number(), z.null()]).optional(),
  // Optional explanatory text.
  notes: z.string().nullish(),
});

export type RawFinding = z.input<typeof RawFindingSchema>;

export const NormalizedFindingSchema = z.object({
  uid: z.string().uuid().describe("Generated UUID that uniquely identifies this record."),
  id: z.string().min(1).describe("Source ID; multiple records may share it."),
  caseIds: z.array(z.string().describe("Case identifier."))
    .describe("Linked case IDs; empty when no case is assigned."),
  entity: z.string().min(1).describe("Observed value, such as a domain, address, or handle."),
  type: ArtifactTypeSchema.describe("Normalized category of the finding."),
  inferredType: ArtifactTypeSchema.nullable().describe(
    "Inferred category when it differs from the source type; otherwise null.",
  ),
  sourceUrl: z.string().nullable().describe(
    "Validated HTTP(S) source link, or null when unavailable.",
  ),
  observedAt: z.string().nullable().describe(
    "Observation time in UTC ISO format, or null when invalid or missing.",
  ),
  notes: z.string().describe("Source notes, with missing notes represented as an empty string."),
  qualityFlags: z.array(z.string().describe("A detected source-data quality issue."))
    .describe("Detected source-data quality issues."),
}).describe("A normalized finding from the source dataset.");

export type NormalizedFinding = z.infer<typeof NormalizedFindingSchema>;
