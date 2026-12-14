/** Prepared SQLite queries for searching findings, looking them up, and listing cases. */

import type { DatabaseSync } from "node:sqlite";
import type { ArtifactType, NormalizedFinding } from "./types.ts";

export interface SearchFindingsFilters {
  type?: string;
  caseId?: string;
  quality?: string;
  sort?: "newest" | "oldest";
  limit?: number;
  offset?: number;
}

export interface SearchFindingsOptions extends SearchFindingsFilters {
  query?: string;
}

export interface SearchFindingsResult {
  total: number;
  limit: number;
  offset: number;
  items: NormalizedFinding[];
}

interface FindingRow {
  uid: string;
  id: string;
  case_ids: string;
  entity: string;
  type: ArtifactType;
  inferred_type: ArtifactType | null;
  source_url: string | null;
  observed_at: string | null;
  notes: string;
  quality_flags: string;
}

/** Shared columns keep query results in the same shape. */
const SELECT_FINDING_COLUMNS = `
  f.uid,
  f.id,
  (SELECT json_group_array(fc.case_id) FROM finding_cases fc WHERE fc.uid = f.uid) AS case_ids,
  f.entity,
  f.type,
  f.inferred_type,
  f.source_url,
  f.observed_at,
  f.notes,
  f.quality_flags
`;

/** A null filter value means that filter was not requested. */
const FILTER_WHERE = `
  (:type IS NULL OR f.type = :type)
  AND (:caseId IS NULL OR EXISTS (
    SELECT 1 FROM finding_cases fc WHERE fc.uid = f.uid AND fc.case_id = :caseId
  ))
  AND (
    :quality IS NULL
    OR (:quality = 'any' AND json_array_length(f.quality_flags) > 0)
    OR EXISTS (SELECT 1 FROM json_each(f.quality_flags) WHERE value = :quality)
  )
`;

/** Turn input words into literal FTS5 prefix terms joined with AND. */
export function buildFtsQuery(rawQuery: string): string | null {
  // Punctuation is a separator; only letters, numbers, and underscores become terms.
  const words = rawQuery.match(/[\p{L}\p{N}_]+/gu) ?? [];
  if (words.length === 0) return null;

  return words.map((word) => `"${word}"*`).join(" AND ");
}

/** Search entity and notes from plain text. */
export function searchFindings(
  db: DatabaseSync,
  options: SearchFindingsOptions = {},
): SearchFindingsResult {
  const { query: rawQuery, ...filters } = options;
  const query = rawQuery?.trim() ?? "";

  // With no text, return findings that match only the selected filters.
  if (!query) return searchWithFilters(db, filters);

  const ftsQuery = buildFtsQuery(query);
  if (!ftsQuery) return emptySearchResults(filters);

  return searchFindingsFTS(db, ftsQuery, filters);
}

/** Search the FTS index with a query that is already in FTS syntax. */
export function searchFindingsFTS(
  db: DatabaseSync,
  ftsQuery: string,
  filters: SearchFindingsFilters = {},
): SearchFindingsResult {
  const query = ftsQuery.trim();
  if (!query) return emptySearchResults(filters);

  const parameters = { ...getFilterParameters(filters), ftsQuery: query };
  const fromAndWhere = `
    FROM findings_fts
    JOIN findings f ON f.uid = findings_fts.uid
    WHERE findings_fts MATCH :ftsQuery AND ${FILTER_WHERE}
  `;

  return readFindings(db, fromAndWhere, parameters, filters);
}

/** Search findings using only the selected type and case filters. */
function searchWithFilters(
  db: DatabaseSync,
  filters: SearchFindingsFilters = {},
): SearchFindingsResult {
  const parameters = getFilterParameters(filters);
  const fromAndWhere = `
    FROM findings f
    WHERE ${FILTER_WHERE}
  `;

  return readFindings(db, fromAndWhere, parameters, filters);
}

function getFilterParameters(filters: SearchFindingsFilters) {
  return {
    type: filters.type?.trim().toLowerCase() || null,
    caseId: filters.caseId?.trim().toUpperCase() || null,
    quality: filters.quality?.trim() || null,
  };
}

/** Share counting, sorting, pagination, and row mapping between both search paths. */
function readFindings(
  db: DatabaseSync,
  fromAndWhere: string,
  parameters: { type: string | null; caseId: string | null; quality: string | null; ftsQuery?: string },
  filters: SearchFindingsFilters,
): SearchFindingsResult {
  const limit = clamp(filters.limit, 50, 1, 200);
  const offset = clamp(filters.offset, 0, 0, 100_000);
  const orderDirection = filters.sort === "oldest" ? "ASC" : "DESC";

  // Count all matches before pagination so even an empty page has the right total.
  const count = db
    .prepare(`SELECT COUNT(*) AS total ${fromAndWhere}`)
    .get(parameters) as { total: number };
  // Return observations in requested order; rowid keeps ties stable.
  const rows = db
    .prepare(`
      SELECT ${SELECT_FINDING_COLUMNS}
      ${fromAndWhere}
      ORDER BY f.observed_at ${orderDirection}, f.rowid ASC
      LIMIT :limit OFFSET :offset
    `)
    .all({ ...parameters, limit, offset }) as unknown as FindingRow[];

  return { total: count.total, limit, offset, items: rows.map(mapFindingRow) };
}

function emptySearchResults(filters: SearchFindingsFilters): SearchFindingsResult {
  return {
    total: 0,
    limit: clamp(filters.limit, 50, 1, 200),
    offset: clamp(filters.offset, 0, 0, 100_000),
    items: [],
  };
}

/** Return the one finding with this generated UID, if it exists. */
export function getFindingByUid(db: DatabaseSync, uid: string): NormalizedFinding | null {
  const key = uid.trim();
  if (!key) return null;

  const row = db
    .prepare(`
      SELECT ${SELECT_FINDING_COLUMNS}
      FROM findings f
      WHERE f.uid = :uid
    `)
    .get({ uid: key }) as FindingRow | undefined;

  if (!row) return null;
  return mapFindingRow(row);
}

/** Return every finding with this source ID; source IDs can be repeated. */
export function getFindingsById(db: DatabaseSync, id: string): NormalizedFinding[] {
  const key = id.trim();
  if (!key) return [];

  const rows = db
    .prepare(`
      SELECT ${SELECT_FINDING_COLUMNS}
      FROM findings f
      WHERE f.id = :id
      ORDER BY f.rowid ASC
    `)
    .all({ id: key }) as unknown as FindingRow[];

  return rows.map(mapFindingRow);
}

/** List all cases sorted by case ID with their associated finding counts. */
export function listCases(db: DatabaseSync): Array<{ caseId: string; findingCount: number }> {
  return db
    .prepare(`
      SELECT case_id AS caseId, COUNT(*) AS findingCount
      FROM finding_cases
      GROUP BY case_id
      ORDER BY case_id ASC
    `)
    .all() as unknown as Array<{ caseId: string; findingCount: number }>;
}

/** Summarize total findings, flagged anomaly count, and per-type counts for the UI header and filter pills. */
export function getDatasetSummary(db: DatabaseSync): {
  totalFindings: number;
  flaggedFindings: number;
  typeCounts: Record<string, number>;
} {
  const totalRow = db.prepare("SELECT COUNT(*) AS count FROM findings").get() as { count: number };
  const flaggedRow = db
    .prepare("SELECT COUNT(*) AS count FROM findings WHERE json_array_length(quality_flags) > 0")
    .get() as { count: number };
  const typeRows = db
    .prepare("SELECT type, COUNT(*) AS count FROM findings GROUP BY type ORDER BY type ASC")
    .all() as Array<{ type: string; count: number }>;

  return {
    totalFindings: totalRow.count,
    flaggedFindings: flaggedRow.count,
    typeCounts: Object.fromEntries(typeRows.map((row) => [row.type, row.count])),
  };
}

/** Return other sightings sharing the same entity string (case-insensitive). */
export function getRelatedFindingsByEntity(db: DatabaseSync, uid: string): NormalizedFinding[] {
  const key = uid.trim();
  if (!key) return [];

  const rows = db
    .prepare(`
      SELECT ${SELECT_FINDING_COLUMNS}
      FROM findings f
      WHERE lower(f.entity) = (SELECT lower(entity) FROM findings WHERE uid = :uid)
        AND f.uid != :uid
      ORDER BY f.observed_at DESC, f.rowid ASC
      LIMIT 12
    `)
    .all({ uid: key }) as unknown as FindingRow[];

  return rows.map(mapFindingRow);
}

/** Convert SQLite column names and JSON text back into a finding. */
function mapFindingRow(row: FindingRow): NormalizedFinding {
  return {
    uid: row.uid,
    id: row.id,
    caseIds: JSON.parse(row.case_ids) as string[],
    entity: row.entity,
    type: row.type,
    inferredType: row.inferred_type,
    sourceUrl: row.source_url,
    observedAt: row.observed_at,
    notes: row.notes,
    qualityFlags: JSON.parse(row.quality_flags) as string[],
  };
}

/** Keep pagination values within safe limits. */
function clamp(value: number | undefined, fallback: number, min: number, max: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
  // Drop decimals, then keep the number between min and max.
  return Math.max(min, Math.min(max, Math.trunc(value)));
}
