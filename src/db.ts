/** Load normalized findings into an in-memory (or file-backed) SQLite FTS5 database. */

import { readFile } from "node:fs/promises";
import { DatabaseSync } from "node:sqlite";
import { normalizeFindings } from "./normalize-findings.ts";
import type { NormalizedFinding } from "./types.ts";

const SCHEMA_SQL = `
CREATE TABLE findings (
  uid TEXT PRIMARY KEY,
  id TEXT NOT NULL,
  entity TEXT NOT NULL,
  type TEXT NOT NULL,
  inferred_type TEXT,
  source_url TEXT,
  observed_at TEXT,
  notes TEXT NOT NULL,
  quality_flags TEXT NOT NULL
);

CREATE INDEX idx_findings_id ON findings(id);
CREATE INDEX idx_findings_type ON findings(type);
CREATE INDEX idx_findings_observed_at ON findings(observed_at);

CREATE TABLE finding_cases (
  uid TEXT NOT NULL,
  case_id TEXT NOT NULL,
  PRIMARY KEY (uid, case_id),
  FOREIGN KEY (uid) REFERENCES findings(uid) ON DELETE CASCADE
);

CREATE INDEX idx_finding_cases_case_id ON finding_cases(case_id);

CREATE VIRTUAL TABLE findings_fts USING fts5(
  uid UNINDEXED,
  entity,
  notes,
  tokenize = 'unicode61 remove_diacritics 2'
);
`;

/** Create a SQLite database and insert normalized findings inside one transaction. */
export function createFindingsDatabase(
  findings: NormalizedFinding[],
  location = ":memory:",
): DatabaseSync {
  const db = new DatabaseSync(location);
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec(SCHEMA_SQL);

  const insertFinding = db.prepare(`
    INSERT INTO findings (
      uid, id, entity, type, inferred_type,
      source_url, observed_at, notes, quality_flags
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const insertCase = db.prepare(
    "INSERT INTO finding_cases (uid, case_id) VALUES (?, ?)",
  );
  const insertFts = db.prepare(
    "INSERT INTO findings_fts (uid, entity, notes) VALUES (?, ?, ?)",
  );

  db.exec("BEGIN");
  try {
    for (const item of findings) {
      insertFinding.run(
        item.uid,
        item.id,
        item.entity,
        item.type,
        item.inferredType,
        item.sourceUrl,
        item.observedAt,
        item.notes,
        JSON.stringify(item.qualityFlags),
      );

      for (const caseId of item.caseIds) {
        insertCase.run(item.uid, caseId);
      }

      insertFts.run(item.uid, item.entity, item.notes);
    }
    db.exec("COMMIT");
    return db;
  } catch (error) {
    db.exec("ROLLBACK");
    db.close();
    throw error;
  }
}

/** Read a findings JSON file, normalize its records, and return a ready SQLite database. */
export async function loadFindingsDatabase(
  jsonPath: string,
  location = ":memory:",
): Promise<DatabaseSync> {
  const rawJson = JSON.parse(await readFile(jsonPath, "utf8")) as
    | unknown[]
    | { findings?: unknown };
  const rawFindings = Array.isArray(rawJson) ? rawJson : rawJson.findings;
  const findings = normalizeFindings(rawFindings);
  return createFindingsDatabase(findings, location);
}
