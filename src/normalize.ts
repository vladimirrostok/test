/** Convert raw findings into the consistent shape used by the app. */

import { randomUUID } from "node:crypto";
import { sanitizeUrl } from "@braintree/sanitize-url";
import validator from "validator";
import {
  RawFindingSchema,
  type ArtifactType,
  type NormalizedFinding,
  type RawFinding,
  type SourceType,
} from "./types.ts";

const TYPE_ALIASES: Record<SourceType, ArtifactType> = {
  ip: "ip",
  ipv4: "ip",
  ipv6: "ip",
  domain: "domain",
  email: "email",
  handle: "handle",
  alias: "alias",
  wallet: "wallet",
  url: "url",
  other: "other",
};

export function inferEntityType(entity: string): ArtifactType | null {
  if (!entity) return null;
  if (validator.isIP(entity)) return 'ip';
  if (validator.isEthereumAddress(entity) || validator.isBtcAddress(entity)) return 'wallet';
  if (validator.isEmail(entity)) return 'email';
  if (validator.isURL(entity, { protocols: ['http', 'https'], require_protocol: true })) return 'url';
  if (validator.isFQDN(entity)) return 'domain';
  return null;
}

export function sanitizeSourceUrl(rawUrl: unknown): {
  sourceUrl: string | null;
  error: "invalid" | null;
} {
  if (rawUrl == null || rawUrl === "") return { sourceUrl: null, error: null };
  if (typeof rawUrl !== "string") return { sourceUrl: null, error: "invalid" };
  const trimmed = rawUrl.trim();
  if (!trimmed) return { sourceUrl: null, error: null };

  const parsed = URL.parse(sanitizeUrl(trimmed));
  if (!parsed) return { sourceUrl: null, error: "invalid" };
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { sourceUrl: null, error: "invalid" };
  }
  return { sourceUrl: parsed.toString(), error: null };
}

export function normalizeObservedAt(raw: unknown): {
  observedAt: string | null;
  flag: string | null;
} {
  let date: Date | null = null;

  if (typeof raw === "number") {
    if (Number.isFinite(raw)) {
      const milliseconds = raw < 1e11 ? raw * 1000 : raw;
      date = new Date(milliseconds);
    }
  } else if (typeof raw === "string") {
    const timestamp = raw.trim();
    if (timestamp) date = new Date(timestamp);
  }

  if (!date || Number.isNaN(date.getTime()))
    return { observedAt: null, flag: "invalid_timestamp" };
  return { observedAt: date.toISOString(), flag: null };
}

export function normalizeCaseIds(raw: unknown): {
  caseIds: string[];
  flags: string[];
} {
  let items: unknown[];
  if (Array.isArray(raw)) items = raw;
  else items = [raw];

  const caseIds: string[] = [];
  let hasDuplicateCaseId = false;

  for (const item of items) {
    if (typeof item !== "string" || !item.trim()) continue;
    const caseId = item.trim().toUpperCase();
    if (caseIds.includes(caseId)) hasDuplicateCaseId = true;
    else caseIds.push(caseId);
  }

  const flags: string[] = [];
  if (hasDuplicateCaseId) flags.push("duplicate_case_id");
  return { caseIds, flags };
}

/** Normalize one finding in isolation. */
export function normalizeFinding(rawValue: unknown): NormalizedFinding {
  const raw = (rawValue ?? {}) as RawFinding;
  const parsed = RawFindingSchema.parse(raw);
  const id = parsed.id;
  const normalizedEntity = parsed.entity;
  const normalizedType = TYPE_ALIASES[parsed.type];
  const detectedType = inferEntityType(normalizedEntity);
  const inferredType = detectedType !== normalizedType ? detectedType : null;
  const { caseIds, flags: caseFlags } = normalizeCaseIds(parsed.caseId);
  const { observedAt, flag: timestampFlag } = normalizeObservedAt(parsed.observedAt);
  const urlResult = sanitizeSourceUrl(raw.sourceUrl);
  const sourceUrl = urlResult.sourceUrl;
  const notes = parsed.notes ?? "";

  const qualityFlags: string[] = [];
  if (inferredType) qualityFlags.push("type_entity_mismatch");
  qualityFlags.push(...caseFlags);
  if (timestampFlag) qualityFlags.push(timestampFlag);

  if (urlResult.error) qualityFlags.push("invalid_source_url");

  return {
    uid: randomUUID(),
    id,
    caseIds,
    entity: normalizedEntity,
    type: normalizedType,
    inferredType,
    sourceUrl,
    observedAt,
    notes,
    qualityFlags,
  };
}

/**
 * Normalize a full findings collection and flag repeated source IDs.
 *
 * Duplicate source IDs (e.g. F-10578, F-10401) can only be detected across the
 * entire list, not within a single record.
 */
export function normalizeFindings(rawFindings: unknown): NormalizedFinding[] {
  if (!Array.isArray(rawFindings)) {
    throw new TypeError("Expected findings to be an array");
  }

  // Normalize each record individually first (assigning a unique `uid` to every row).
  const findings = rawFindings.map(normalizeFinding);

  // Count how many times each source `id` appears across the dataset.
  const idCounts = new Map<string, number>();
  for (const finding of findings) {
    idCounts.set(finding.id, (idCounts.get(finding.id) ?? 0) + 1);
  }

  // Flag every record whose source `id` collides while preserving its unique `uid`.
  for (const finding of findings) {
    if ((idCounts.get(finding.id) ?? 0) > 1) {
      finding.qualityFlags.unshift("duplicate_id");
    }
  }

  return findings;
}
