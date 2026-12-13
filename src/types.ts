import { z } from "zod";

export type ArtifactType =
  | "ip"
  | "domain"
  | "email"
  | "handle"
  | "alias"
  | "wallet"
  | "url"
  | "other";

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

export interface NormalizedFinding {
  // Generated UUID that uniquely identifies this normalized record.
  uid: string;
  // The source ID; multiple records may share it, so we use UUID above to dinstiguish them.
  id: string;
  // Cleaned, unique case IDs used to associate this record with cases.
  caseIds: string[];
  // The observed value after trimming; it may be any text, including an address or alias.
  entity: string;
  // The source's category after trimming and cleaning data and applying known type aliases.
  type: ArtifactType;
  // A confident correction when entity format conflicts with type; otherwise null.
  inferredType: ArtifactType | null;
  // A validated HTTP(S) source URL, or null when empty, invalid, or unsafe.
  sourceUrl: string | null;
  // Valid observation time in UTC ISO format, or null when invalid or missing.
  observedAt: string | null;
  // Source notes, with missing notes represented as an empty string.
  notes: string;
  // Normalization or data-quality issues detected for this record.
  qualityFlags: string[];
}
