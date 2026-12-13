/** Normalize a list of findings and flag repeated source IDs. */

import { normalizeFinding } from "./normalize.ts";
import type { NormalizedFinding } from "./types.ts";

export function normalizeFindings(rawFindings: unknown): NormalizedFinding[] {
  if (!Array.isArray(rawFindings)) {
    throw new TypeError("Expected findings to be an array");
  }

  const findings = rawFindings.map(normalizeFinding);
  const idCounts = new Map<string, number>();

  for (const finding of findings) {
    idCounts.set(finding.id, (idCounts.get(finding.id) ?? 0) + 1);
  }

  for (const finding of findings) {
    if ((idCounts.get(finding.id) ?? 0) > 1) {
      finding.qualityFlags.unshift("duplicate_id");
    }
  }

  return findings;
}